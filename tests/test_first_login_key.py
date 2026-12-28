"""Первый вход на сервер по SSH-ключу и пользователем не root.

Часть хостеров создаёт сервер без пароля и без входа root: есть пользователь и
его SSH-ключ. Раньше установщик на первом входе принимал только пароль, и
владельцу приходилось руками включать на сервере вход по паролю. Теперь пустой
ответ на вопрос о пароле ведёт к вопросу о файле закрытого ключа, который сервер
уже принимает. Этим ключом установщик входит, записывает пользователю
управляющий ключ каскада и дальше работает только им, а права root получает
через sudo: без пароля либо с паролем, который спрашивает и проверяет.

Проверяется каждое место, где установщик берёт сервер под управление, отказы на
негодный файл ключа, повторы после отказа сервера и то, что ни ключ владельца,
ни его парольная фраза не попадают в inventory, Vault, аргументы программ и на
диск. Вход проверен и на настоящем OpenSSH: sshd запущен от обычного
пользователя на 127.0.0.1 со своим ключом узла и своим authorized_keys.
"""

from __future__ import annotations

import contextlib
import getpass
import io
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import test_combined_flags as combined_base
import test_front_restore as restore_base
import test_one_run_install as wizard_base
import test_replace_exit as replace_base
from test_standby_exit import InstallerCase, deploy, read_vault

ROOT = Path(__file__).parents[1]
DEPLOY_PATH = ROOT / "scripts" / "lib" / "interactive_deploy.py"
KEYGEN = shutil.which("ssh-keygen")
SSH = shutil.which("ssh")
SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").is_file() else None)
AGENT = shutil.which("ssh-agent")
ADD = shutil.which("ssh-add")
GREP = shutil.which("grep")
BASH = shutil.which("bash")
LINUX = os.name != "nt"
NEW = "203.0.113.50"
# Значения стенда: пароль sudo «сервера» и парольная фраза ключа владельца.
SUDO_VALUE = "stand sudo value"
PHRASE = "stand phrase 42"
KEY_BODY = "fixture key body"
PASSWORD_QUESTION = "Enter - вход по SSH-ключу"
KEY_QUESTION = "Файл закрытого SSH-ключа"
HINT = "на вопрос о пароле нажмите Enter"
DENIED = "ubuntu@203.0.113.50: Permission denied (publickey).\n"
LOGIN_AS = 'Please login as the user "ubuntu" rather than the user "root".\n\n'
# Настоящие функции: часть тестов подменяет их, а стенду нужны сами.
REAL_RUN = subprocess.run
REAL_SCRATCH = getattr(deploy, "login_key_scratch_directory", None)
REAL_ASK_KEY = getattr(deploy, "ask_login_key", None)
REAL_ROOT_CHECK = getattr(deploy, "require_root_for_local_entry", None)
# Отдельный процесс установщика, который держит копию ключа без парольной фразы,
# как во время входа на сервер. Аргументы: файл установщика, ключ, каталог в
# памяти, парольная фраза стенда. Сигналы действуют по умолчанию, как у
# установщика, запущенного из терминала: сам набор тестов могли запустить и с
# отключённым SIGHUP.
COPY_HOLDER = """
import importlib.util, signal, sys, time
from pathlib import Path
spec = importlib.util.spec_from_file_location("interactive_deploy_copy_holder", sys.argv[1])
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)
deploy.login_key_scratch_directory = lambda: sys.argv[3]
for number in (signal.SIGHUP, signal.SIGTERM):
    signal.signal(number, signal.SIG_DFL)
with deploy.login_key_identity(deploy.LoginKey(Path(sys.argv[2]), sys.argv[4])):
    print("copy is ready", flush=True)
    time.sleep(120)
"""


def key_like_file(path: Path, mode: int = 0o600) -> Path:
    """Файл с заголовком закрытого ключа: там, где ssh подменён, настоящий ключ не нужен."""
    dashes = "-" * 5
    # Заголовок собран из частей: целая строка остановила бы проверку секретов
    # репозитория (scripts/check-secrets.sh), хотя ключа в файле нет.
    kind = " ".join(("OPENSSH", "PRIVATE", "KEY"))
    path.write_text(
        f"{dashes}BEGIN {kind}{dashes}\n{KEY_BODY}\n{dashes}END {kind}{dashes}\n",
        encoding="ascii",
    )
    path.chmod(mode)
    return path


def real_key(path: Path, phrase: str = "") -> Path:
    """Настоящая пара ключей, созданная на время теста."""
    REAL_RUN([KEYGEN, "-q", "-t", "ed25519", "-N", phrase, "-f", str(path)], check=True, timeout=60)
    return path


def public_fields(path: Path) -> str:
    """Тип и тело открытого ключа без комментария."""
    return " ".join(path.read_text(encoding="ascii").split()[:2])


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(LINUX and KEYGEN, "нужен настоящий ssh-keygen на Linux")
class KeyFileTests(unittest.TestCase):
    """Вопрос о файле ключа владельца: что принимается, что нет и что при этом сказано."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        # Каталог «в памяти» для копии ключа без парольной фразы: у стенда он свой.
        self.memory = self.dir / "memory"
        self.memory.mkdir()
        patcher = mock.patch.object(deploy, "login_key_scratch_directory", return_value=str(self.memory))
        patcher.start()
        self.addCleanup(patcher.stop)

    def ask(self, typed: list[str], hidden: tuple[str, ...] = ()) -> object:
        """Задать вопрос о файле ключа; ответы владельца - typed, скрытые - hidden."""
        answers, phrases = iter(typed), iter(hidden)
        self.hidden_questions: list[str] = []

        def secret(label: str) -> str:
            self.hidden_questions.append(label)
            return next(phrases)

        with mock.patch("builtins.input", side_effect=lambda _label="": next(answers)) as asked, \
                mock.patch.object(deploy.getpass, "getpass", side_effect=secret), \
                mock.patch("builtins.print") as printed:
            try:
                result: object = deploy.ask_login_key()
            except SystemExit as stopped:
                result = stopped
        self.questions = [str(call.args[0]) for call in asked.call_args_list]
        self.printed = "\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        return result

    def test_key_file_is_taken_and_left_as_it_is(self) -> None:
        path = real_key(self.dir / "provider")
        before = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
        self.assertEqual(self.ask([str(path)]), deploy.LoginKey(path, ""))
        self.assertIn(KEY_QUESTION, self.questions[0])
        self.assertIn("Enter - на сервере уже стоит управляющий ключ", self.questions[0])
        self.assertEqual(self.hidden_questions, [])
        self.assertEqual((path.read_bytes(), stat.S_IMODE(path.stat().st_mode)), before)
        self.assertEqual(list(self.memory.iterdir()), [])

    def test_tilde_means_the_home_directory(self) -> None:
        path = real_key(self.dir / "provider")
        with mock.patch.dict(os.environ, {"HOME": str(self.dir)}):
            self.assertEqual(self.ask(["~/provider"]), deploy.LoginKey(path, ""))

    def test_enter_means_the_control_key_is_already_on_the_server(self) -> None:
        self.assertIsNone(self.ask([""]))
        self.assertEqual(len(self.questions), 1)
        self.assertEqual(self.printed, "")

    def test_public_half_is_refused_and_the_question_is_repeated(self) -> None:
        path = real_key(self.dir / "provider")
        self.assertEqual(self.ask([f"{path}.pub", str(path)]), deploy.LoginKey(path, ""))
        self.assertIn("открытый ключ", self.printed)
        self.assertIn("без .pub", self.printed)
        # Открытый ключ узнаётся и по содержимому, без расширения.
        renamed = self.dir / "renamed"
        shutil.copy(f"{path}.pub", renamed)
        renamed.chmod(0o600)
        self.assertIn("открытый ключ", deploy.login_key_problem(renamed))

    def test_open_permissions_get_the_exact_command_and_are_not_touched(self) -> None:
        path = real_key(self.dir / "provider")
        path.chmod(0o644)
        self.assertIsNone(self.ask([str(path), ""]))
        self.assertIn(f"\n  chmod 600 {path}", self.printed)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        # Имя с пробелом - в кавычках: команду можно выполнить как есть.
        spaced = self.dir / "my key"
        shutil.copy(path, spaced)
        spaced.chmod(0o640)
        self.assertTrue(deploy.login_key_problem(spaced).endswith(f"chmod 600 '{spaced}'"))

    def test_what_is_not_a_private_key_is_named(self) -> None:
        self.assertIn("нет либо он недоступен", deploy.login_key_problem(self.dir / "absent"))
        self.assertIn("не обычный файл", deploy.login_key_problem(self.dir))
        text = self.dir / "notes"
        text.write_text("not a key\n", encoding="ascii")
        text.chmod(0o600)
        self.assertIn("не похож на закрытый ключ", deploy.login_key_problem(text))
        putty = self.dir / "provider.ppk"
        putty.write_text("PuTTY-User-Key-File-3: ssh-ed25519\n", encoding="ascii")
        putty.chmod(0o600)
        self.assertIn("в формате PuTTY", deploy.login_key_problem(putty))
        # Заголовок как у ключа, а ключа внутри нет: это видит ssh-keygen.
        broken = key_like_file(self.dir / "broken")
        self.assertEqual(deploy.login_key_problem(broken), "")
        with self.assertRaises(deploy.LoginKeyError) as refused:
            deploy.open_login_key(broken)
        self.assertIn("ssh-keygen не читает", str(refused.exception))

    def test_three_wrong_answers_end_the_question(self) -> None:
        absent = str(self.dir / "absent")
        result = self.ask([absent, absent, absent])
        self.assertIsInstance(result, SystemExit)
        # Первый раз вопрос задаётся до любого входа на сервер.
        self.assertEqual(str(result), "Файл закрытого SSH-ключа не принят с 3 попыток: вход на сервер не выполнялся")
        self.assertEqual(len(self.questions), 3)
        self.assertEqual(self.printed.count("Не подходит:"), 3)

    def test_empty_answer_to_the_passphrase_question_is_refused_at_once(self) -> None:
        # Enter на вопросе о фразе: защищённый ключ без фразы сервер не открыл бы,
        # а причиной отказа был бы назван сам сервер.
        path = real_key(self.dir / "locked", PHRASE)
        with mock.patch.object(deploy.getpass, "getpass", return_value=""), \
                self.assertRaises(deploy.LoginKeyError) as refused:
            deploy.open_login_key(path)
        self.assertEqual(str(refused.exception), "ключ защищён парольной фразой, а фраза не введена.")
        # Вопрос о файле задаётся заново, и со второго раза ключ принят.
        self.assertEqual(self.ask([str(path), str(path)], ("", PHRASE)), deploy.LoginKey(path, PHRASE))
        self.assertIn("Не подходит: ключ защищён парольной фразой, а фраза не введена.", self.printed)
        self.assertEqual(len(self.hidden_questions), 2)
        self.assertEqual(list(self.memory.iterdir()), [])

    def test_windows_line_ends_are_named_with_the_exact_command(self) -> None:
        path = real_key(self.dir / "provider")
        windows = self.dir / "from windows"
        windows.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        windows.chmod(0o600)
        self.assertIsNone(self.ask([str(windows), ""]))
        self.assertIn("переводы строк Windows (CRLF), и ssh такой ключ не читает", self.printed)
        self.assertIn(f"\n  sed -i 's/\\r$//' '{windows}'", self.printed)
        # Сам установщик файл не правит.
        self.assertIn(b"\r\n", windows.read_bytes())
        # Команда из сообщения исправляет файл, и после неё ключ принят.
        subprocess.run(["sed", "-i", r"s/\r$//", str(windows)], check=True, timeout=30)
        self.assertEqual(self.ask([str(windows)]), deploy.LoginKey(windows, ""))
        # Ключ в формате PEM ssh читает и с такими переводами строк: он не отклоняется.
        pem = self.dir / "pem"
        REAL_RUN([KEYGEN, "-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "", "-f", str(pem)],
                 check=True, timeout=120)
        pem.write_bytes(pem.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(self.ask([str(pem)]), deploy.LoginKey(pem, ""))

    def test_protected_key_asks_for_its_passphrase(self) -> None:
        path = real_key(self.dir / "locked", PHRASE)
        before = path.read_bytes()
        self.assertEqual(self.ask([str(path)], (PHRASE,)), deploy.LoginKey(path, PHRASE))
        self.assertEqual(self.hidden_questions, ["Парольная фраза ключа locked (ввод скрыт): "])
        # Файл владельца прежний и по-прежнему защищён, копии нигде не осталось.
        self.assertEqual(path.read_bytes(), before)
        self.assertIs(deploy.login_key_is_protected(path), True)
        self.assertEqual(list(self.memory.iterdir()), [])

    def test_wrong_passphrase_repeats_the_question(self) -> None:
        path = real_key(self.dir / "locked", PHRASE)
        self.assertEqual(
            self.ask([str(path), str(path)], ("other words", PHRASE)), deploy.LoginKey(path, PHRASE)
        )
        self.assertIn("парольная фраза к ключу не подошла", self.printed)
        self.assertEqual(list(self.memory.iterdir()), [])

    def test_copy_without_the_passphrase_lives_only_while_it_is_used(self) -> None:
        path = real_key(self.dir / "locked", PHRASE)
        before = path.read_bytes()
        with deploy.login_key_identity(deploy.LoginKey(path, PHRASE)) as identity:
            self.assertNotEqual(identity, path)
            self.assertEqual(identity.parent.parent, self.memory)
            self.assertEqual(stat.S_IMODE(identity.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(identity.parent.stat().st_mode), 0o700)
            # Копия открывается без фразы, и это тот же ключ.
            shown = subprocess.run(
                [KEYGEN, "-y", "-P", "", "-f", str(identity)], capture_output=True, text=True, timeout=60, check=True
            )
            self.assertEqual(" ".join(shown.stdout.split()[:2]), public_fields(Path(f"{path}.pub")))
        self.assertEqual(list(self.memory.iterdir()), [])
        self.assertEqual(path.read_bytes(), before)

    def test_copy_is_removed_when_the_login_fails(self) -> None:
        path = real_key(self.dir / "locked", PHRASE)
        with self.assertRaises(RuntimeError):
            with deploy.login_key_identity(deploy.LoginKey(path, PHRASE)):
                self.assertEqual(len(list(self.memory.iterdir())), 1)
                raise RuntimeError("вход оборвался")
        self.assertEqual(list(self.memory.iterdir()), [])

    def test_copy_is_removed_when_the_ssh_session_of_the_owner_drops(self) -> None:
        # Обрыв SSH (SIGHUP) и остановка (SIGTERM) во время входа: по умолчанию они
        # завершают процесс без очистки, и копия ключа без фразы осталась бы в памяти.
        path = real_key(self.dir / "locked", PHRASE)
        for number in (signal.SIGHUP, signal.SIGTERM):
            memory = self.dir / f"memory-{number.name}"
            memory.mkdir()
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", COPY_HOLDER, str(DEPLOY_PATH), str(path), str(memory), PHRASE],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            self.addCleanup(child.stdout.close)
            self.addCleanup(child.kill)
            self.assertEqual(child.stdout.readline().strip(), "copy is ready", number.name)
            # Копия на месте: именно её должен убрать обрыв.
            self.assertEqual([item.name for item in memory.rglob("identity")], ["identity"])
            child.send_signal(number)
            child.wait(timeout=60)
            self.assertEqual(list(memory.iterdir()), [], number.name)

    def test_handlers_of_the_signals_are_put_back_and_a_standing_one_is_kept(self) -> None:
        def standing(_number: int, _frame: object) -> None:
            return None

        for number, handler in ((signal.SIGHUP, signal.SIG_DFL), (signal.SIGTERM, standing)):
            previous = signal.signal(number, handler)
            self.addCleanup(signal.signal, number, signal.SIG_DFL if previous is None else previous)
        with deploy.hangup_as_interrupt():
            self.assertIs(signal.getsignal(signal.SIGHUP), deploy._raise_keyboard_interrupt)
            # Свой обработчик есть у общего запуска функций и у защищённой части deploy.
            self.assertIs(signal.getsignal(signal.SIGTERM), standing)
        self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_DFL)
        self.assertIs(signal.getsignal(signal.SIGTERM), standing)

    def test_copy_left_by_a_killed_run_is_removed_at_the_next_start(self) -> None:
        old = self.memory / "kalimera-login-key-killed"
        old.mkdir()
        (old / "identity").write_text("stand\n", encoding="ascii")
        fresh = self.memory / "kalimera-login-key-running"
        fresh.mkdir()
        other = self.memory / "other-directory"
        other.mkdir()
        hour_ago = time.time() - 3600
        for directory in (old, other):
            os.utime(directory, (hour_ago, hour_ago))
        # Запуск установщика, который дальше разбора аргументов не идёт.
        with mock.patch.object(sys, "argv", ["interactive_deploy.py"]), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            deploy.run_installer()
        # Каталог моложе срока может принадлежать запуску, который входит на сервер сейчас.
        self.assertEqual(sorted(item.name for item in self.memory.iterdir()),
                         ["kalimera-login-key-running", "other-directory"])
        # То же перед каждой новой копией.
        old.mkdir()
        os.utime(old, (hour_ago, hour_ago))
        with deploy.login_key_identity(deploy.LoginKey(real_key(self.dir / "locked", PHRASE), PHRASE)):
            self.assertFalse(old.exists())

    def test_key_without_a_passphrase_is_used_in_place(self) -> None:
        path = real_key(self.dir / "provider")
        with mock.patch.object(deploy.subprocess, "run") as run:
            with deploy.login_key_identity(deploy.LoginKey(path)) as identity:
                self.assertEqual(identity, path)
        run.assert_not_called()
        self.assertEqual(list(self.memory.iterdir()), [])

    def test_passphrase_never_reaches_arguments_or_environment(self) -> None:
        path = real_key(self.dir / "locked", PHRASE)
        real = subprocess.run
        calls: list[tuple[list[str], dict]] = []

        def run(argv, **options):
            calls.append(([str(item) for item in argv], options))
            return real(argv, **options)

        with mock.patch.dict(os.environ, {"DISPLAY": ":0", "SSH_ASKPASS": "/usr/bin/false"}), \
                mock.patch.object(deploy.subprocess, "run", side_effect=run):
            with deploy.login_key_identity(deploy.LoginKey(path, PHRASE)):
                pass
        self.assertEqual(len(calls), 1)
        argv, options = calls[0]
        self.assertEqual(argv[1:5], ["-p", "-N", "", "-f"])
        self.assertNotIn(PHRASE, " ".join(argv))
        self.assertNotIn(PHRASE, " ".join(options["env"].values()))
        # Фраза идёт стандартным вводом; без своего сеанса ssh-keygen ждал бы её с терминала.
        self.assertEqual(options["input"], (PHRASE + "\n").encode())
        self.assertIs(options["start_new_session"], True)
        self.assertEqual(options["env"]["SSH_ASKPASS_REQUIRE"], "never")
        self.assertNotIn("DISPLAY", options["env"])
        self.assertNotIn("SSH_ASKPASS", options["env"])

    def test_protected_key_is_refused_when_there_is_no_memory_directory(self) -> None:
        path = real_key(self.dir / "locked", PHRASE)
        listing = sorted(item.name for item in self.dir.iterdir())
        with mock.patch.object(deploy, "login_key_scratch_directory", return_value=None):
            self.assertIsNone(self.ask([str(path), ""], (PHRASE,)))
        self.assertIn("каталога в памяти", self.printed)
        self.assertIn("ssh-keygen -p -f КОПИЯ", self.printed)
        self.assertEqual(sorted(item.name for item in self.dir.iterdir()), listing)

    def test_memory_directory_is_never_the_disk(self) -> None:
        memory = str(self.memory)
        # От root - каталог временных секретов установщика, без прав root - каталог сеанса.
        with mock.patch.object(deploy, "volatile_directory", return_value=memory):
            self.assertEqual(REAL_SCRATCH(), memory)
        with mock.patch.object(deploy, "volatile_directory", return_value=None), \
                mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": memory}):
            self.assertEqual(REAL_SCRATCH(), memory)
        # Ни /run, ни каталога сеанса, ни /dev/shm: каталог на диске взамен не берётся.
        with mock.patch.object(deploy, "volatile_directory", return_value=None), \
                mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(self.dir / "absent")}), \
                mock.patch.object(deploy.os, "access", return_value=False):
            self.assertIsNone(REAL_SCRATCH())


@unittest.skipUnless(LINUX, "нужна оболочка sh")
class RemoteCommandTests(unittest.TestCase):
    """Команда, которую установщик выполняет на сервере, и вызов ssh вокруг неё."""

    LINE = "ssh-ed25519 AAAAstand control"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.authorized = self.home / ".ssh" / "authorized_keys"

    def write(self, line: str | None = None) -> int:
        """Выполнить команду записи ключа настоящей sh; домашний каталог - стенда."""
        return subprocess.run(
            ["/bin/sh", "-c", deploy.INSTALL_CONTROL_KEY_COMMAND],
            input=(self.LINE if line is None else line) + "\n", text=True, capture_output=True, timeout=30,
            env={"HOME": str(self.home), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}, cwd="/", check=False,
        ).returncode

    def test_key_is_written_once_with_strict_permissions(self) -> None:
        self.assertEqual(self.write(), 0)
        self.assertEqual(self.write(), 0)
        self.assertEqual(self.authorized.read_text(encoding="ascii"), self.LINE + "\n")
        self.assertEqual(stat.S_IMODE(self.authorized.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.authorized.parent.stat().st_mode), 0o700)

    def test_key_is_not_glued_to_a_last_line_without_a_newline(self) -> None:
        self.authorized.parent.mkdir(mode=0o700)
        self.authorized.write_text("ssh-ed25519 AAAAowner provider", encoding="ascii")
        self.assertEqual(self.write(), 0)
        self.assertEqual(self.write(), 0)
        self.assertEqual(
            self.authorized.read_text(encoding="ascii").splitlines(),
            ["ssh-ed25519 AAAAowner provider", self.LINE],
        )

    def test_existing_keys_and_their_file_are_kept(self) -> None:
        self.authorized.parent.mkdir(mode=0o700)
        self.authorized.write_text("ssh-ed25519 AAAAowner provider\n", encoding="ascii")
        self.authorized.chmod(0o640)
        self.assertEqual(self.write(), 0)
        self.assertEqual(
            self.authorized.read_text(encoding="ascii"), f"ssh-ed25519 AAAAowner provider\n{self.LINE}\n"
        )
        # Права чужого файла команда не меняет.
        self.assertEqual(stat.S_IMODE(self.authorized.stat().st_mode), 0o640)

    def test_empty_input_writes_nothing(self) -> None:
        self.assertNotEqual(self.write(""), 0)
        self.assertFalse(self.authorized.exists())

    def test_ssh_is_called_with_exactly_the_named_key(self) -> None:
        public = self.home / "control.pub"
        public.write_text(self.LINE + "\n", encoding="ascii")
        reply = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(deploy, "require_command", side_effect=lambda name: name), \
                mock.patch.object(deploy.subprocess, "run", return_value=reply) as run:
            self.assertEqual(
                deploy.install_control_key(NEW, "ubuntu", 2222, Path("/keys/provider"), public), (0, "")
            )
        argv, options = run.call_args.args[0], run.call_args.kwargs
        self.assertEqual(argv[0], "ssh")
        for option in ("BatchMode=yes", "IdentitiesOnly=yes", "StrictHostKeyChecking=accept-new",
                       "ConnectTimeout=10", "ConnectionAttempts=1", "ServerAliveInterval=5"):
            self.assertIn(option, argv)
        self.assertEqual(argv[argv.index("-i") + 1], "/keys/provider")
        self.assertEqual(argv.count("-i"), 1)
        self.assertEqual(argv[argv.index("-p") + 1], "2222")
        self.assertEqual(argv[-2:], [f"ubuntu@{NEW}", deploy.INSTALL_CONTROL_KEY_COMMAND])
        # Строка ключа уходит стандартным вводом, на вход отведено 45 секунд.
        self.assertEqual(options["input"], self.LINE + "\n")
        self.assertEqual(options["timeout"], 45)

    def test_sudo_password_goes_through_the_standard_input_only(self) -> None:
        reply = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(deploy, "require_command", side_effect=lambda name: name), \
                mock.patch.object(deploy.subprocess, "run", return_value=reply) as run:
            verdict = deploy.sudo_password_verdict(NEW, "ubuntu", 2222, Path("/keys/control"), SUDO_VALUE)
        self.assertEqual(verdict, ("ok", ""))
        argv, options = run.call_args.args[0], run.call_args.kwargs
        self.assertNotIn(SUDO_VALUE, " ".join(argv))
        self.assertNotIn("env", options)
        self.assertEqual(options["input"], SUDO_VALUE + "\n")
        self.assertEqual(argv[argv.index("-i") + 1], "/keys/control")
        self.assertIn("BatchMode=yes", argv)
        # sudo читает пароль со стандартного ввода и не принимает запомненный вход.
        self.assertEqual(argv[-1], "env LC_ALL=C sudo -k -S -p '' true")

    def test_sudo_answers_are_told_apart(self) -> None:
        def verdict(code: int, text: str = "") -> tuple[str, str]:
            reply = mock.Mock(returncode=code, stdout="", stderr=text)
            with mock.patch.object(deploy, "require_command", side_effect=lambda name: name), \
                    mock.patch.object(deploy.subprocess, "run", return_value=reply):
                return deploy.sudo_password_verdict(NEW, "ubuntu", 22, Path("/keys/control"), SUDO_VALUE)

        self.assertEqual(verdict(1, "Sorry, try again.\nsudo: 1 incorrect password attempt\n")[0], "wrong")
        self.assertEqual(verdict(1, "sudo: no password was provided\n")[0], "wrong")
        self.assertEqual(verdict(1, "ubuntu is not in the sudoers file.\n")[0], "denied")
        self.assertEqual(
            verdict(1, "Sorry, user ubuntu is not allowed to execute '/usr/bin/true' as root on host.\n")[0],
            "denied",
        )
        self.assertEqual(verdict(127, "env: 'sudo': No such file or directory\n"), ("denied", "команды sudo на сервере нет"))
        # Связь оборвалась: это не отказ в правах, пароль спрашивается снова.
        kind, detail = verdict(255, "ssh: connect to host 203.0.113.50 port 22: Connection refused\n")
        self.assertEqual((kind, detail), ("wrong", "на этом порту сервер не принимает соединения SSH"))
        with mock.patch.object(deploy, "require_command", side_effect=lambda name: name), \
                mock.patch.object(deploy.subprocess, "run", side_effect=subprocess.TimeoutExpired("ssh", 60)):
            self.assertEqual(
                deploy.sudo_password_verdict(NEW, "ubuntu", 22, Path("/keys/control"), SUDO_VALUE)[0], "wrong"
            )

    def test_reply_of_the_server_is_collected_only_on_request(self) -> None:
        reply = mock.Mock(returncode=142, stdout=LOGIN_AS, stderr="")
        with mock.patch.object(deploy, "require_command", side_effect=lambda name: name), \
                mock.patch.object(deploy.SESSION, "run", return_value=reply) as run:
            collected: list[str] = []
            self.assertFalse(deploy.ssh_connection_works(NEW, "root", 22, Path("/keys/control"), "", collected))
            self.assertEqual(collected, [LOGIN_AS])
            self.assertIs(run.call_args.kwargs["stdout"], subprocess.PIPE)
            # Без списка вызов прежний: ответ отбрасывается.
            self.assertFalse(deploy.ssh_connection_works(NEW, "root", 22, Path("/keys/control")))
            self.assertIs(run.call_args.kwargs["stdout"], subprocess.DEVNULL)
            self.assertNotIn("text", run.call_args.kwargs)

    def test_check_of_the_control_key_can_offer_that_key_alone(self) -> None:
        reply = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(deploy, "require_command", side_effect=lambda name: name), \
                mock.patch.object(deploy.SESSION, "run", return_value=reply) as run:
            self.assertTrue(deploy.ssh_connection_works(NEW, "ubuntu", 22, Path("/keys/control")))
            usual = list(run.call_args.args[0])
            self.assertTrue(deploy.ssh_connection_works(NEW, "ubuntu", 22, Path("/keys/control"), "", None, True))
            alone = list(run.call_args.args[0])
            self.assertTrue(deploy.passwordless_sudo_works(NEW, "ubuntu", 22, Path("/keys/control")))
            sudo = list(run.call_args.args[0])
        # Проверки работающего каскада идут прежним вызовом: ключи из ssh-agent им не мешают.
        self.assertNotIn("IdentitiesOnly=yes", usual)
        # На новом сервере предлагается только управляющий ключ; остальной вызов тот же.
        self.assertEqual(alone[:3] + alone[5:], usual)
        self.assertEqual(alone[3:5], ["-o", "IdentitiesOnly=yes"])
        # Так же идёт и проверка sudo без пароля: её делает только первый вход.
        self.assertIn("IdentitiesOnly=yes", sudo)
        self.assertEqual(sudo[sudo.index("IdentitiesOnly=yes") - 1], "-o")
        self.assertEqual(sudo[-2:], [f"ubuntu@{NEW}", "sudo -n true"])
        self.assertEqual(sudo[sudo.index("-i") + 1], "/keys/control")

    def test_name_from_the_server_is_taken_only_in_a_safe_form(self) -> None:
        self.assertEqual(deploy.suggested_login_user(LOGIN_AS), "ubuntu")
        self.assertEqual(deploy.suggested_login_user('Please login as the user "ec2-user" rather than'), "ec2-user")
        for name in ("{{ lookup('pipe','id') }}", "a b", "Root", "x;reboot", ""):
            reply = f'Please login as the user "{name}" rather than the user "root".'
            self.assertEqual(deploy.suggested_login_user(reply), "", name)
            # Сервер просит другого пользователя, но имя в inventory не годится.
            self.assertEqual(
                deploy.key_login_refusal(reply, "root"), "сервер просит входить другим пользователем, а не root"
            )
        self.assertEqual(
            deploy.key_login_refusal(LOGIN_AS, "root"), "сервер просит входить пользователем ubuntu, а не root"
        )
        self.assertEqual(
            deploy.key_login_refusal(DENIED, "ubuntu"), "сервер не принимает этот ключ для пользователя ubuntu"
        )
        self.assertIn("known_hosts", deploy.key_login_refusal("Host key verification failed.\n", "root"))
        # Строка сервера печатается без управляющих символов терминала.
        self.assertEqual(deploy.key_login_refusal("weird \x1b[31mreply\x07\n", "root"), "ответ ssh: weird [31mreply")
        self.assertEqual(deploy.key_login_refusal("", "root"), "")


class LoginCase(unittest.TestCase):
    """new_server_login с сервером, поведение которого задаёт тест."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.key = deploy.LoginKey(key_like_file(self.dir / "provider"))
        self.other = deploy.LoginKey(key_like_file(self.dir / "second"))
        self.public = self.dir / "control.pub"
        self.public.write_text("ssh-ed25519 AAAAstand control\n", encoding="ascii")
        self.private = self.dir / "control"

    def login(
        self,
        *,
        user: str = "root",
        password: str = "",
        key: object = "provider",
        installs: tuple = ((0, ""),),
        control: tuple = (True,),
        sudo_free: bool = True,
        verdicts: tuple = (),
        hidden: tuple = (),
        again: tuple = (),
        decisions: tuple = (),
        typed: tuple | None = None,
    ) -> object:
        """Войти на новый сервер.

        installs - что сервер отвечает на вход ключом владельца, по попыткам;
        control - принимает ли он управляющий ключ (пара - с ответом сервера);
        verdicts - что отвечает проверка пароля sudo; hidden - скрытые ответы
        владельца; again - ответы на повторный вопрос о файле ключа; decisions -
        ответы «да/нет»; typed - то же, что again, но вопрос о файле задаёт сам
        установщик, а typed - набранные на него строки.
        """
        install_replies, control_replies, verdict_replies = iter(installs), iter(control), iter(verdicts)
        secrets_, keys, answers = iter(hidden), iter(again), iter(decisions)
        lines = iter(typed or ())
        self.installs: list[tuple] = []
        self.control_checks: list[tuple] = []
        self.checked_alone: list[bool] = []
        self.hidden_questions: list[str] = []
        self.yes_no_questions: list[str] = []
        self.verdict_checks: list[tuple] = []

        def install(host, login, port, identity, public_key):
            self.installs.append((host, login, port, Path(identity), public_key))
            reply = next(install_replies)
            if isinstance(reply, BaseException):
                raise reply
            return reply

        def works(host, login, port, private_key, _tunnel="", reply=None, only_this_key=False):
            self.control_checks.append((host, login, port, private_key))
            self.checked_alone.append(only_this_key)
            answer = next(control_replies)
            if isinstance(answer, tuple):
                answer, text = answer
                if reply is not None:
                    reply.append(text)
            return answer

        def secret(label):
            self.hidden_questions.append(label)
            return next(secrets_)

        def decide(label, _default=True):
            self.yes_no_questions.append(label)
            return next(answers)

        def verdict(_host, login, _port, _private_key, candidate):
            self.verdict_checks.append((login, candidate))
            return next(verdict_replies)

        def given_again(*_server_state):
            return next(keys)

        # Вопрос о файле задаёт сам установщик либо на него отвечает стенд.
        question = given_again if typed is None else REAL_ASK_KEY
        with contextlib.ExitStack() as stack:
            enter = stack.enter_context
            enter(mock.patch.object(deploy, "install_control_key", side_effect=install))
            enter(mock.patch.object(deploy, "ssh_connection_works", side_effect=works))
            enter(mock.patch.object(deploy, "passwordless_sudo_works", return_value=sudo_free))
            enter(mock.patch.object(deploy, "sudo_password_verdict", side_effect=verdict))
            enter(mock.patch.object(deploy, "prompt_secret", side_effect=secret))
            enter(mock.patch.object(deploy, "prompt_bool", side_effect=decide))
            enter(mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(lines)))
            self.asked_again = enter(mock.patch.object(deploy, "ask_login_key", side_effect=question))
            self.bootstrap = enter(mock.patch.object(deploy, "bootstrap_key", return_value="typed once"))
            printed = enter(mock.patch("builtins.print"))
            try:
                result: object = deploy.new_server_login(
                    NEW, user, 22, password, self.public, self.private, "новый основной EXIT",
                    self.key if key == "provider" else key,
                )
            except SystemExit as stopped:
                result = stopped
        self.printed = "\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        return result


class LoginTests(LoginCase):
    def test_password_keeps_the_previous_way(self) -> None:
        self.assertEqual(self.login(password="typed once", key=None), ("root", "typed once"))
        self.bootstrap.assert_called_once_with(NEW, "root", 22, "typed once", self.public, "новый основной EXIT")
        self.assertEqual((self.installs, self.control_checks), ([], []))

    def test_owner_key_installs_the_control_key_and_checks_it(self) -> None:
        self.assertEqual(self.login(), ("root", ""))
        self.assertEqual(self.installs, [(NEW, "root", 22, self.key.path, self.public)])
        self.assertEqual(self.control_checks, [(NEW, "root", 22, self.private)])
        self.bootstrap.assert_not_called()
        self.assertEqual(self.hidden_questions, [])
        self.assertIn("управляющий ключ установлен, вход по нему проверен", self.printed)
        # Одной строкой: файл ключа на ENTRY больше не нужен.
        note = next(line for line in self.printed.splitlines() if "больше не нужен" in line)
        self.assertIn(f"Файл {self.key.path} для этого сервера больше не нужен", note)
        self.assertIn("положен на ENTRY для установки, удалите его", note)

    def test_user_whose_sudo_asks_nothing_gets_no_password(self) -> None:
        self.assertEqual(self.login(user="ubuntu"), ("ubuntu", ""))
        self.assertEqual(self.hidden_questions, [])
        self.assertIn("sudo пользователя ubuntu работает без пароля", self.printed)

    def test_sudo_password_is_asked_once_and_checked_on_the_server(self) -> None:
        result = self.login(user="ubuntu", sudo_free=False, hidden=(SUDO_VALUE,), verdicts=(("ok", ""),))
        self.assertEqual(result, ("ubuntu", SUDO_VALUE))
        self.assertEqual(self.hidden_questions, [f"Пароль sudo пользователя ubuntu на {NEW} (ввод скрыт): "])
        self.assertEqual(self.verdict_checks, [("ubuntu", SUDO_VALUE)])
        self.assertIn("sudo пользователя ubuntu спрашивает пароль", self.printed)
        # Сам пароль не печатается.
        self.assertNotIn(SUDO_VALUE, self.printed)

    def test_wrong_sudo_password_is_asked_again(self) -> None:
        result = self.login(
            user="ubuntu", sudo_free=False, hidden=("first try", "", SUDO_VALUE),
            verdicts=(("wrong", "пароль sudo не подошёл"), ("ok", "")),
        )
        self.assertEqual(result, ("ubuntu", SUDO_VALUE))
        self.assertEqual(len(self.hidden_questions), 3)
        # Пустой ответ на сервер не отправляется.
        self.assertEqual(self.verdict_checks, [("ubuntu", "first try"), ("ubuntu", SUDO_VALUE)])
        self.assertIn("пароль sudo не подошёл. Введите его ещё раз.", self.printed)
        self.assertIn("пароль sudo не может быть пустым", self.printed)

    def test_three_wrong_sudo_passwords_stop_and_say_what_is_left_on_the_server(self) -> None:
        result = self.login(
            user="ubuntu", sudo_free=False, hidden=("one", "two", "three"),
            verdicts=(("wrong", "пароль sudo не подошёл"),) * 3,
        )
        self.assertIsInstance(result, SystemExit)
        self.assertIn("sudo пользователя ubuntu требует пароль", str(result))
        self.assertIn("остался управляющий ключ каскада; больше на сервере ничего не изменено.", str(result))
        self.assertNotIn("Ничего не изменено.", str(result))
        self.assertEqual(len(self.hidden_questions), 3)

    def test_same_refusal_with_the_control_key_changes_nothing(self) -> None:
        result = self.login(
            user="ubuntu", key=None, sudo_free=False, hidden=("one", "two", "three"),
            verdicts=(("wrong", "пароль sudo не подошёл"),) * 3,
        )
        self.assertIsInstance(result, SystemExit)
        self.assertTrue(str(result).endswith("Ничего не изменено."))
        self.assertEqual(self.installs, [])

    def test_user_without_sudo_rights_is_refused_by_name(self) -> None:
        result = self.login(
            user="ubuntu", key=None, sudo_free=False, hidden=(SUDO_VALUE,),
            verdicts=(("denied", "sudo ему не разрешён"),),
        )
        self.assertIsInstance(result, SystemExit)
        self.assertIn("у пользователя ubuntu нет прав sudo (sudo ему не разрешён)", str(result))
        self.assertIn("нужен root либо пользователь с sudo", str(result))
        self.assertTrue(str(result).endswith("Ничего не изменено."))
        self.assertEqual(len(self.hidden_questions), 1)
        # С ключом владельца на сервере уже записан управляющий ключ: об этом сказано.
        result = self.login(
            user="ubuntu", sudo_free=False, hidden=(SUDO_VALUE,), verdicts=(("denied", "команды sudo на сервере нет"),),
        )
        self.assertIn("остался управляющий ключ каскада", str(result))
        self.assertNotIn("Ничего не изменено.", str(result))

    def test_refused_key_is_explained_and_asked_again(self) -> None:
        result = self.login(installs=((255, DENIED), (0, "")), again=(self.other,))
        self.assertEqual(result, ("root", ""))
        self.assertEqual([call[3] for call in self.installs], [self.key.path, self.other.path])
        # Вопрос знает, что сказать о сервере, если ответ так и не будет принят.
        self.asked_again.assert_called_once_with("Ничего не изменено.")
        self.assertIn(f"Новый основной EXIT не открылся вашим ключом (root@{NEW}:22): "
                      "сервер не принимает этот ключ для пользователя root.", self.printed)
        # Больше не нужен тот файл, которым вход удался.
        self.assertIn(f"Файл {self.other.path} для этого сервера больше не нужен", self.printed)

    def test_three_refusals_stop_and_nothing_is_changed(self) -> None:
        result = self.login(installs=((255, DENIED),) * 3, again=(self.key, self.key))
        self.assertIsInstance(result, SystemExit)
        self.assertEqual(len(self.installs), 3)
        self.assertIn("не открылся вашим ключом", str(result))
        self.assertIn(f"ssh -i ФАЙЛ_КЛЮЧА -p 22 root@{NEW}", str(result))
        self.assertTrue(str(result).endswith("Ничего не изменено."))
        self.assertEqual(self.control_checks, [])

    def test_enter_on_the_repeated_question_tries_the_control_key(self) -> None:
        result = self.login(installs=((255, DENIED),), again=(None,), control=(True,))
        self.assertEqual(result, ("root", ""))
        self.assertEqual(len(self.installs), 1)
        self.assertIn("вход по управляющему ключу уже работает, пароль не нужен", self.printed)

    def test_server_that_names_another_user_offers_to_log_in_as_that_user(self) -> None:
        result = self.login(installs=((142, LOGIN_AS), (0, "")), decisions=(True,), sudo_free=True)
        self.assertEqual(result, ("ubuntu", ""))
        self.assertIn("сервер просит входить пользователем ubuntu, а не root", self.printed)
        self.assertEqual(self.yes_no_questions, ["Войти пользователем ubuntu"])
        self.assertEqual([call[1] for call in self.installs], ["root", "ubuntu"])
        # Тем же ключом: файл заново не спрашивается.
        self.asked_again.assert_not_called()
        self.assertEqual(self.control_checks, [(NEW, "ubuntu", 22, self.private)])

    def test_declined_user_leads_back_to_the_key_question(self) -> None:
        result = self.login(installs=((142, LOGIN_AS), (0, "")), decisions=(False,), again=(self.other,))
        self.assertEqual(result, ("root", ""))
        self.assertEqual([(call[1], call[3]) for call in self.installs],
                         [("root", self.key.path), ("root", self.other.path)])

    def test_control_key_variant_hears_the_server_too(self) -> None:
        result = self.login(key=None, control=((False, LOGIN_AS), (True, "")), decisions=(True,), user="root")
        self.assertEqual(result, ("ubuntu", ""))
        self.assertEqual(self.installs, [])
        self.assertIn("не принимает управляющий ключ", self.printed)
        self.assertIn("сервер просит входить пользователем ubuntu, а не root", self.printed)

    def test_control_key_that_is_not_on_the_server_changes_nothing(self) -> None:
        result = self.login(key=None, control=(False, False, False), again=(None, None))
        self.assertIsInstance(result, SystemExit)
        self.assertIn(f"не принимает управляющий ключ (root@{NEW}:22)", str(result))
        self.assertIn("укажите файл своего ключа", str(result))
        self.assertTrue(str(result).endswith("Ничего не изменено."))
        self.assertEqual(len(self.control_checks), 3)
        self.assertEqual(self.asked_again.call_count, 2)

    def test_silent_server_is_tried_again_without_the_question(self) -> None:
        result = self.login(installs=(subprocess.TimeoutExpired("ssh", 45), (0, "")))
        self.assertEqual(result, ("root", ""))
        self.asked_again.assert_not_called()
        self.assertIn("сервер не ответил за 45 секунд", self.printed)
        self.assertIn("повтор подключения без повторного вопроса о ключе", self.printed)

    def test_key_that_was_written_but_is_not_accepted_is_named(self) -> None:
        result = self.login(installs=((0, ""),) * 3, control=(False,) * 3, again=(self.key, self.key))
        self.assertIsInstance(result, SystemExit)
        self.assertIn("управляющий ключ записан в ~/.ssh/authorized_keys пользователя root", str(result))
        self.assertIn("AuthorizedKeysFile", str(result))
        self.assertIn("остался управляющий ключ каскада", str(result))
        self.assertNotIn("Ничего не изменено.", str(result))

    def test_wrong_answers_after_the_key_was_written_say_what_is_left_on_the_server(self) -> None:
        # Ключ владельца принят, управляющий ключ записан, но сервер его не принимает.
        # Дальше владелец трижды ошибся в имени файла: отказ не говорит «вход не выполнялся».
        absent = str(self.dir / "absent")
        result = self.login(installs=((0, ""),), control=(False,), typed=(absent, absent, absent))
        self.assertIsInstance(result, SystemExit)
        self.assertEqual(
            str(result),
            "Файл закрытого SSH-ключа не принят с 3 попыток. В ~/.ssh/authorized_keys пользователя root "
            "остался управляющий ключ каскада; больше на сервере ничего не изменено.",
        )
        self.assertEqual(len(self.installs), 1)
        # Сервер отказал во входе, на нём ничего не записано: так и сказано.
        result = self.login(installs=((255, DENIED),), typed=(absent, absent, absent))
        self.assertEqual(str(result), "Файл закрытого SSH-ключа не принят с 3 попыток. Ничего не изменено.")

    def test_control_key_is_checked_alone_without_the_keys_of_the_agent(self) -> None:
        # Иначе вход удался бы ключом владельца из ssh-agent, а управляющего ключа,
        # которым дальше работает Ansible, на сервере могло бы не быть.
        self.assertEqual(self.login(), ("root", ""))
        self.assertEqual(self.checked_alone, [True])
        self.assertEqual(self.login(key=None), ("root", ""))
        self.assertEqual(self.checked_alone, [True])
        self.login(key=None, control=(False, False, False), again=(None, None))
        self.assertEqual(self.checked_alone, [True, True, True])

    def test_key_that_does_not_open_is_named_before_any_connection(self) -> None:
        locked = deploy.LoginKey(self.key.path, PHRASE)
        with mock.patch.object(deploy, "login_key_scratch_directory", return_value=None):
            result = self.login(key=locked, again=(None,), control=(True,))
        self.assertEqual(result, ("root", ""))
        self.assertEqual(self.installs, [])
        self.assertIn("каталога в памяти для его временной копии на этой машине нет", self.printed)


class KeyPlaceCase(InstallerCase):
    """Команда установщика, которая берёт сервер под управление, и сервер с входом по ключу."""

    def setUp(self) -> None:
        super().setUp()
        self.keys = self.root / "owner-keys"
        self.keys.mkdir()
        self.key_file = key_like_file(self.keys / "provider")

    def ask(
        self,
        command,
        *arguments: object,
        typed: list[str],
        ports: tuple[int, ...] = (22, 56777),
        hidden: tuple[str, ...] = ("",),
        decisions: tuple[bool, ...] = (),
        sudo: str | None = None,
        extra: tuple = (),
        cloud_image: bool = False,
    ):
        """Выполнить команду с ответами владельца; сервер принимает ключ владельца.

        sudo - None: права root без пароля; строка - пароль, который принимает sudo.
        cloud_image - сервер отвечает на вход root так, как облачные образы Ubuntu:
        просит войти пользователем ubuntu. В self.output - вопросы и сообщения в
        порядке их появления.
        """
        words, numbers, secrets_, answers = iter(typed), iter(ports), iter(hidden), iter(decisions)
        self.output: list[str] = []
        self.hidden_questions: list[str] = []
        self.installed: list[tuple] = []

        def typed_answer(label, *_arguments, **_keywords):
            self.output.append(f"? {label}")
            return next(words)

        def hidden_answer(label):
            self.hidden_questions.append(label)
            self.output.append(f"? {label}")
            return next(secrets_)

        def install(host, user, port, identity, public_key):
            self.installed.append((host, user, port, str(identity), public_key.name))
            return (142, LOGIN_AS) if cloud_image and user == "root" else (0, "")

        def verdict(_host, _user, _port, _private_key, candidate):
            return ("ok", "") if candidate == sudo else ("wrong", "пароль sudo не подошёл")

        def printed(*values: object, **_keywords: object) -> None:
            self.output.append(" ".join(str(value) for value in values))

        with contextlib.ExitStack() as stack:
            enter = stack.enter_context
            enter(mock.patch.object(deploy, "prompt", side_effect=typed_answer))
            enter(mock.patch.object(deploy, "prompt_port", side_effect=lambda *_a, **_k: next(numbers)))
            enter(mock.patch.object(deploy, "prompt_bool", side_effect=lambda *_a, **_k: next(answers, False)))
            enter(mock.patch.object(deploy, "prompt_secret", side_effect=hidden_answer))
            enter(mock.patch.object(deploy, "require_public_endpoint"))
            enter(mock.patch.object(deploy, "resolve_single_public_ipv4", side_effect=lambda value, _label: value))
            # Пароля нет: установка ключа по паролю не вызывается ни разу.
            self.bootstrap = enter(mock.patch.object(deploy, "bootstrap_key", side_effect=AssertionError))
            enter(mock.patch.object(deploy, "login_key_is_protected", return_value=False))
            enter(mock.patch.object(deploy, "install_control_key", side_effect=install))
            enter(mock.patch.object(deploy, "ssh_connection_works", return_value=True))
            enter(mock.patch.object(deploy, "passwordless_sudo_works", return_value=(sudo is None)))
            enter(mock.patch.object(deploy, "sudo_password_verdict", side_effect=verdict))
            enter(mock.patch.object(deploy, "remote_observed_ssh_source_ipv4", return_value="192.0.2.10"))
            enter(mock.patch.object(deploy, "probe_tcp_route", return_value=dict(self.CLEAN_ROUTE)))
            enter(mock.patch.object(deploy, "forget_ssh_host"))
            enter(mock.patch.object(deploy, "ui_panel"))
            enter(mock.patch("builtins.print", side_effect=printed))
            for patcher in extra:
                enter(patcher)
            return command(self.production, self.vault_password, *arguments)

    def position(self, fragment: str) -> int:
        return next(index for index, line in enumerate(self.output) if fragment in line)

    def assert_hint_password_key_order(self, whose: str) -> None:
        """Подсказка о входе по ключу стоит до вопроса о пароле, вопрос о файле ключа - сразу после него."""
        password = self.position(f"? Пароль SSH {whose} (ввод скрыт; {PASSWORD_QUESTION}): ")
        self.assertLess(self.position(HINT), password)
        self.assertLess(self.position("укажите при создании сервера"), password)
        self.assertEqual(self.position(f"? {KEY_QUESTION}"), password + 1)

    def assert_key_left_no_trace(self) -> None:
        """Ни путь к ключу владельца, ни его содержимое никуда не записаны; сам файл прежний."""
        needle = str(self.key_file).encode()
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and self.keys not in path.parents:
                data = path.read_bytes()
                self.assertNotIn(needle, data, path)
                self.assertNotIn(KEY_BODY.encode(), data, path)
        vault = str(read_vault(self.vault_path))
        self.assertNotIn(str(self.key_file), vault)
        self.assertNotIn(KEY_BODY, vault)
        self.assertIn(KEY_BODY, self.key_file.read_text(encoding="ascii"))
        self.assertEqual(stat.S_IMODE(self.key_file.stat().st_mode), 0o600)
        self.assertEqual(sorted(item.name for item in self.keys.iterdir()), ["provider"])

    def exit_host(self, name: str) -> dict:
        return deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"][name]

    def front(self) -> dict:
        return deploy.load_yaml(self.hosts_path)["all"]["children"]["front"]["hosts"]["front-managed"]


class StandbyAndThirdExitTests(KeyPlaceCase):
    STANDBY, THIRD = "198.51.100.7", "198.51.100.9"

    def test_standby_exit_is_taken_by_the_owner_key_with_a_sudo_password(self) -> None:
        self.assertTrue(self.ask(
            deploy.enable_standby_exit, typed=[self.STANDBY, "ubuntu", str(self.key_file)],
            hidden=("", SUDO_VALUE), sudo=SUDO_VALUE,
        ))
        self.assert_hint_password_key_order("резервного EXIT")
        self.assertEqual(self.installed, [(self.STANDBY, "ubuntu", 22, str(self.key_file), "awg-iac-production.pub")])
        self.assertEqual(self.hidden_questions[1], f"Пароль sudo пользователя ubuntu на {self.STANDBY} (ввод скрыт): ")
        # Пароль sudo лежит там же, где раньше лежал пароль SSH пользователя не root.
        standby = self.exit_host(deploy.STANDBY_EXIT_HOST)
        self.assertEqual(standby["ansible_user"], "ubuntu")
        self.assertEqual(standby["ansible_become_password"], "{{ vault_exit_standby_become_password }}")
        self.assertEqual(standby["ansible_ssh_private_key_file"], str(self.home / ".ssh" / "awg-iac-production"))
        self.assertEqual(read_vault(self.vault_path)["vault_exit_standby_become_password"], SUDO_VALUE)
        self.assert_key_left_no_trace()

    def test_root_by_key_needs_no_sudo_and_no_password(self) -> None:
        self.assertTrue(self.ask(deploy.enable_standby_exit, typed=[self.STANDBY, "root", str(self.key_file)]))
        self.assertEqual(len(self.hidden_questions), 1)
        self.assertNotIn("ansible_become_password", self.exit_host(deploy.STANDBY_EXIT_HOST))
        self.assertNotIn("vault_exit_standby_become_password", read_vault(self.vault_path))
        self.assert_key_left_no_trace()

    def test_user_whose_sudo_asks_nothing_leaves_nothing_in_the_vault(self) -> None:
        self.assertTrue(self.ask(deploy.enable_standby_exit, typed=[self.STANDBY, "ubuntu", str(self.key_file)]))
        standby = self.exit_host(deploy.STANDBY_EXIT_HOST)
        self.assertEqual(standby["ansible_user"], "ubuntu")
        self.assertIs(standby["ansible_become"], True)
        # Пароля sudo нет: ни пустого значения в Vault, ни ссылки на него у сервера.
        self.assertNotIn("ansible_become_password", standby)
        self.assertNotIn("vault_exit_standby_become_password", read_vault(self.vault_path))

    def test_two_enters_still_mean_the_control_key_on_the_server(self) -> None:
        self.assertTrue(self.ask(deploy.enable_standby_exit, typed=[self.STANDBY, "root", ""]))
        self.assertEqual(self.installed, [])
        self.assertIn("резервный EXIT: вход по управляющему ключу уже работает, пароль не нужен.", self.output)

    def test_wrong_key_file_does_not_end_the_command(self) -> None:
        absent = str(self.keys / "absent")
        self.assertTrue(self.ask(
            deploy.enable_standby_exit, typed=[self.STANDBY, "root", absent, str(self.key_file)],
        ))
        self.assertIn(f"Не подходит: файла {absent} нет либо он недоступен.", self.output)
        self.assertEqual(self.installed[0][3], str(self.key_file))

    def test_third_exit_is_taken_by_the_owner_key(self) -> None:
        self.assertTrue(self.enable())
        self.assertTrue(self.ask(
            deploy.enable_third_exit, typed=[self.THIRD, "ubuntu", str(self.key_file)],
            hidden=("", SUDO_VALUE), sudo=SUDO_VALUE,
        ))
        self.assert_hint_password_key_order("третьего EXIT")
        self.assertEqual(self.installed, [(self.THIRD, "ubuntu", 22, str(self.key_file), "awg-iac-production.pub")])
        third = self.exit_host(deploy.THIRD_EXIT_HOST)
        self.assertEqual(third["ansible_become_password"], "{{ vault_exit_third_become_password }}")
        self.assertEqual(read_vault(self.vault_path)["vault_exit_third_become_password"], SUDO_VALUE)
        self.assert_key_left_no_trace()


class FrontByKeyTests(KeyPlaceCase):
    FRONT = "198.51.100.60"

    def without_front(self) -> None:
        hosts = deploy.load_yaml(self.hosts_path)
        del hosts["all"]["children"]["front"]
        deploy.yaml_write(self.hosts_path, hosts)
        self.front_path.unlink()
        entry = deploy.load_yaml(self.entry_path)
        del entry["front_public_ipv4"]
        deploy.yaml_write(self.entry_path, entry)

    def enable_front(self, user: str, key: str, sudo: str | None = None) -> bool:
        return self.ask(
            deploy.enable_front_profile,
            # Адрес, пользователь и файл ключа; затем домен, почта и режим доступа.
            typed=[self.FRONT, user, key,
                   "front.example.com", "owner@example.com", "1"],
            hidden=("",) + ((sudo,) if sudo else ()), sudo=sudo,
        )

    def test_new_front_is_taken_by_the_owner_key(self) -> None:
        self.without_front()
        self.assertTrue(self.enable_front("ubuntu", str(self.key_file), SUDO_VALUE))
        self.assert_hint_password_key_order("FRONT сервера")
        self.assertEqual(self.installed, [(self.FRONT, "ubuntu", 22, str(self.key_file), "awg-iac-production.pub")])
        self.assertEqual(
            (self.front()["ansible_user"], self.front()["ansible_become_password"]),
            ("ubuntu", "{{ vault_front_become_password }}"),
        )
        self.assertEqual(read_vault(self.vault_path)["vault_front_become_password"], SUDO_VALUE)
        self.assert_key_left_no_trace()

    def test_front_user_with_free_sudo_stores_no_password(self) -> None:
        self.without_front()
        self.assertTrue(self.enable_front("ubuntu", str(self.key_file)))
        self.assertEqual(self.front()["ansible_user"], "ubuntu")
        self.assertNotIn("ansible_become_password", self.front())
        self.assertNotIn("vault_front_become_password", read_vault(self.vault_path))

    def test_front_with_the_control_key_already_on_it(self) -> None:
        self.without_front()
        self.assertTrue(self.enable_front("root", ""))
        self.assertEqual(self.installed, [])
        self.assertEqual(self.front()["ansible_user"], "root")

    def test_new_front_is_taken_as_the_user_the_server_names(self) -> None:
        # Облачный образ: назван root, сервер просит войти пользователем ubuntu.
        # В inventory идёт пользователь, под которым сервер принял вход, и его пароль sudo.
        self.without_front()
        self.assertTrue(self.ask(
            deploy.enable_front_profile,
            typed=[self.FRONT, "root", str(self.key_file), "front.example.com", "owner@example.com", "1"],
            # «Нет» - сайт в корне домена, «да» - войти названным пользователем.
            hidden=("", SUDO_VALUE), sudo=SUDO_VALUE, decisions=(False, True), cloud_image=True,
        ))
        self.assertEqual([entry[1] for entry in self.installed], ["root", "ubuntu"])
        self.assertIn("? Пароль sudo пользователя ubuntu на 198.51.100.60 (ввод скрыт): ", self.output)
        self.assertEqual(
            (self.front()["ansible_user"], self.front()["ansible_become_password"]),
            ("ubuntu", "{{ vault_front_become_password }}"),
        )
        self.assertEqual(read_vault(self.vault_path)["vault_front_become_password"], SUDO_VALUE)

    def replace_front(self, user: str, key: str, sudo: str | None = None, cloud_image: bool = False) -> bool:
        deploy.yaml_write(self.front_path, {
            "awg_node_role": "front", "front_replacement_state": "active", "front_access_modes": ["direct"],
            "front_origin_domain": "old.example.com", "front_certbot_email": "owner@example.com",
        })
        extra = (
            mock.patch.object(deploy, "_front_replacement_state_root", return_value=self.root / "replacement"),
            mock.patch.object(deploy, "_read_front_users_over_ssh", return_value={"schema": 1, "users": []}),
            mock.patch.object(deploy, "read_front_vless_encryption_pair", return_value=None),
        )
        return self.ask(
            deploy.prepare_front_replacement,
            typed=[self.FRONT, user, key, "new.example.com", "owner@example.com"],
            hidden=("",) + ((sudo,) if sudo else ()), sudo=sudo, extra=extra,
            # Единственный вопрос «да/нет» до записи inventory - войти названным пользователем.
            decisions=(True,) if cloud_image else (), cloud_image=cloud_image,
        )

    def test_replacement_front_is_taken_as_the_user_the_server_names(self) -> None:
        self.assertTrue(self.replace_front("root", str(self.key_file), SUDO_VALUE, cloud_image=True))
        self.assertEqual([entry[1] for entry in self.installed], ["root", "ubuntu"])
        self.assertEqual(
            (self.front()["ansible_host"], self.front()["ansible_user"], self.front()["ansible_become_password"]),
            (self.FRONT, "ubuntu", "{{ vault_front_become_password }}"),
        )
        self.assertEqual(read_vault(self.vault_path)["vault_front_become_password"], SUDO_VALUE)

    def test_replacement_front_is_taken_by_the_owner_key(self) -> None:
        self.assertTrue(self.replace_front("ubuntu", str(self.key_file), SUDO_VALUE))
        self.assert_hint_password_key_order("нового FRONT")
        self.assertEqual(self.installed, [(self.FRONT, "ubuntu", 22, str(self.key_file), "awg-iac-production.pub")])
        self.assertEqual(
            (self.front()["ansible_host"], self.front()["ansible_user"], self.front()["ansible_become_password"]),
            (self.FRONT, "ubuntu", "{{ vault_front_become_password }}"),
        )
        self.assertEqual(read_vault(self.vault_path)["vault_front_become_password"], SUDO_VALUE)
        self.assert_key_left_no_trace()

    def test_replacement_front_as_root_stores_no_password(self) -> None:
        self.assertTrue(self.replace_front("root", str(self.key_file)))
        self.assertNotIn("ansible_become_password", self.front())
        self.assertNotIn("vault_front_become_password", read_vault(self.vault_path))


class ReplaceExitByKeyTests(replace_base.ReplaceCase):
    """--replace-exit: прежний помощник замены, сервер принимает ключ владельца."""

    def setUp(self) -> None:
        super().setUp()
        self.keys = self.root / "owner-keys"
        self.keys.mkdir()
        self.key_file = key_like_file(self.keys / "provider")
        self.installed: list[tuple] = []

    def replace_by_key(
        self, user: str, sudo: str | None = None, hidden: tuple[str, ...] = ("",), cloud_image: bool = False
    ) -> object:
        """cloud_image - сервер отвечает на вход root просьбой войти пользователем ubuntu."""
        secrets_ = iter(hidden)
        self.hidden_questions: list[str] = []

        def install(host, login, port, identity, _public_key):
            self.installed.append((host, login, port, str(identity)))
            return (142, LOGIN_AS) if cloud_image and login == "root" else (0, "")

        def secret(label):
            self.hidden_questions.append(label)
            return next(secrets_)

        def verdict(_host, _user, _port, _private_key, candidate):
            return ("ok", "") if candidate == sudo else ("wrong", "пароль sudo не подошёл")

        with mock.patch.object(deploy, "prompt_secret", side_effect=secret), \
                mock.patch.object(deploy, "login_key_is_protected", return_value=False), \
                mock.patch.object(deploy, "install_control_key", side_effect=install), \
                mock.patch.object(deploy, "sudo_password_verdict", side_effect=verdict):
            try:
                return self.replace(
                    user=user, password="", key_file=str(self.key_file), sudo_without_password=sudo is None,
                    state_root=self.root / "state",
                    # «Да» на замену сервера и, для облачного образа, на вход названным пользователем.
                    confirmations=(True, True) if cloud_image else (True,),
                )
            except SystemExit as stopped:
                return stopped

    def test_new_exit_is_taken_as_the_user_the_server_names(self) -> None:
        self.assertIs(self.replace_by_key("root", SUDO_VALUE, ("", SUDO_VALUE), cloud_image=True), True)
        self.assertEqual([entry[1] for entry in self.installed], ["root", "ubuntu"])
        self.assertEqual(self.primary()["ansible_user"], "ubuntu")
        self.assertEqual(self.primary()["ansible_become_password"], "{{ vault_exit_become_password }}")
        self.assertEqual(read_vault(self.vault_path)["vault_exit_become_password"], SUDO_VALUE)

    def test_new_exit_is_taken_by_the_owner_key(self) -> None:
        self.assertIs(self.replace_by_key("root"), True)
        self.assertNotIn("bootstrap", self.events)
        self.assertEqual(self.installed, [(replace_base.NEW, "root", 22, str(self.key_file))])
        self.assertEqual(self.hidden_questions, [f"Пароль SSH нового EXIT (ввод скрыт; {PASSWORD_QUESTION}): "])
        self.assertEqual(self.primary()["ansible_user"], "root")
        self.assertNotIn("ansible_become_password", self.primary())
        shown = [call.args[0] for call in self.printed.call_args_list if call.args]
        self.assertTrue(any(HINT in line for line in shown))
        self.assertTrue(any("больше не нужен" in line for line in shown))

    def test_sudo_password_takes_the_place_of_the_ssh_password(self) -> None:
        self.assertIs(self.replace_by_key("ubuntu", SUDO_VALUE, ("", SUDO_VALUE)), True)
        self.assertEqual(self.primary()["ansible_user"], "ubuntu")
        self.assertEqual(self.primary()["ansible_become_password"], "{{ vault_exit_become_password }}")
        self.assertEqual(read_vault(self.vault_path)["vault_exit_become_password"], SUDO_VALUE)
        # Ни путь к ключу, ни его содержимое не записаны: ни в inventory, ни в отметку замены.
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and self.keys not in path.parents:
                self.assertNotIn(str(self.key_file).encode(), path.read_bytes(), path)
        self.assertNotIn(str(self.key_file), str(read_vault(self.vault_path)))

    def test_wrong_sudo_password_three_times_leaves_the_cascade_as_it_was(self) -> None:
        before = self.snapshot()
        result = self.replace_by_key("ubuntu", SUDO_VALUE, ("", "one", "two", "three"))
        self.assertIsInstance(result, SystemExit)
        self.assertIn("sudo пользователя ubuntu требует пароль", str(result))
        self.assertIn("остался управляющий ключ каскада", str(result))
        self.assertEqual(self.snapshot(), before)


class RestoreFrontByKeyTests(restore_base.RestoreCase):
    """Восстановление FRONT на новом сервере, который пускает только по ключу."""

    def setUp(self) -> None:
        super().setUp()
        self.copy(restore_base.state_archive())
        self.keys = self.root / "owner-keys"
        self.keys.mkdir()
        self.key_file = key_like_file(self.keys / "provider")

    def test_new_front_is_taken_by_the_owner_key(self) -> None:
        installed: list[tuple] = []

        def install(host, login, port, identity, _public_key):
            installed.append((host, login, port, str(identity)))
            return 0, ""

        with mock.patch.object(deploy, "login_key_is_protected", return_value=False), \
                mock.patch.object(deploy, "install_control_key", side_effect=install):
            self.assertTrue(self.restore(user="ubuntu", password="", key_file=str(self.key_file)))
        self.assertNotIn("bootstrap", self.events)
        self.assertEqual(installed, [(restore_base.NEW, "ubuntu", 22, str(self.key_file))])
        self.assertEqual(self.front()["ansible_user"], "ubuntu")
        self.assertNotIn("ansible_become_password", self.front())
        shown = [call.args[0] for call in self.printed.call_args_list if call.args]
        self.assertTrue(any(HINT in line for line in shown))
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and self.keys not in path.parents:
                self.assertNotIn(str(self.key_file).encode(), path.read_bytes(), path)

    def test_new_front_is_taken_as_the_user_the_server_names(self) -> None:
        # Облачный образ: назван root, сервер просит войти пользователем ubuntu.
        logins: list[str] = []

        def install(_host, login, _port, _identity, _public_key):
            logins.append(login)
            return (142, LOGIN_AS) if login == "root" else (0, "")

        with mock.patch.object(deploy, "login_key_is_protected", return_value=False), \
                mock.patch.object(deploy, "install_control_key", side_effect=install):
            # «Да» на восстановление и на вход названным пользователем.
            self.assertTrue(self.restore(
                user="root", password="", key_file=str(self.key_file), confirmations=(True, True)
            ))
        self.assertEqual(logins, ["root", "ubuntu"])
        self.assertEqual(self.front()["ansible_user"], "ubuntu")


class SeveralFeaturesByKeyTests(combined_base.CombinedCase):
    """Новый EXIT в общем запуске нескольких функций: вход по ключу после последнего вопроса."""

    THIRD = "198.51.100.9"

    def run_by_key(self, *flags: str, answers: list[str]) -> str:
        """Общий запуск; новый сервер - облачный образ: root просят войти пользователем ubuntu, sudo с паролем."""
        self.keys = self.root / "owner-keys"
        self.keys.mkdir()
        self.key_file = key_like_file(self.keys / "provider")
        self.installs: list[tuple[str, str]] = []

        def install(host, login, _port, _identity, _public_key):
            self.installs.append((host, login))
            return (142, LOGIN_AS) if login == "root" else (0, "")

        def verdict(_host, _user, _port, _private_key, candidate):
            return ("ok", "") if candidate == SUDO_VALUE else ("wrong", "пароль sudo не подошёл")

        with mock.patch.object(deploy, "login_key_is_protected", return_value=False), \
                mock.patch.object(deploy, "install_control_key", side_effect=install), \
                mock.patch.object(deploy, "ssh_connection_works", return_value=True), \
                mock.patch.object(deploy, "passwordless_sudo_works", return_value=False), \
                mock.patch.object(deploy, "sudo_password_verdict", side_effect=verdict):
            return self.run_deploy(
                # После ответов о сервере - файл ключа и согласие войти названным пользователем.
                *flags, answers=answers + [str(self.key_file), ""], hidden=["", SUDO_VALUE],
            )

    def test_third_exit_takes_the_user_named_by_the_server_and_its_sudo_password(self) -> None:
        self.add_standby()
        text = self.run_by_key(
            "--enable-third-exit", "--enable-dns-via-exit", answers=[self.THIRD, "root", "22", "56790"]
        )
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.installs, [(self.THIRD, "root"), (self.THIRD, "ubuntu")])
        self.bootstrap.assert_not_called()
        third = self.exit_hosts()[deploy.THIRD_EXIT_HOST]
        self.assertEqual(third["ansible_user"], "ubuntu")
        self.assertEqual(third["ansible_become_password"], "{{ vault_exit_third_become_password }}")
        self.assertEqual(read_vault(self.vault_path)["vault_exit_third_become_password"], SUDO_VALUE)
        # Вход на сервер идёт после последнего вопроса запуска и до записи inventory.
        self.assertEqual(self.untouched, [True] * len(self.untouched))
        self.assertIn("Войти пользователем ubuntu", self.questions()[-2])
        self.assertIn("Пароль sudo пользователя ubuntu", self.questions()[-1])
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and self.keys not in path.parents:
                self.assertNotIn(str(self.key_file).encode(), path.read_bytes(), path)
        self.assertNotIn(SUDO_VALUE, text)

    def test_user_named_by_the_server_and_its_sudo_password_reach_the_inventory(self) -> None:
        text = self.run_by_key(
            "--enable-standby-exit", "--enable-dns-via-exit", answers=list(combined_base.STANDBY_ANSWERS)
        )
        keys, key_file = self.keys, self.key_file
        installs = [login for _host, login in self.installs]
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(installs, ["root", "ubuntu"])
        self.bootstrap.assert_not_called()
        standby = self.exit_hosts()[combined_base.STANDBY]
        self.assertEqual(standby["ansible_user"], "ubuntu")
        self.assertEqual(standby["ansible_become_password"], "{{ vault_exit_standby_become_password }}")
        self.assertEqual(read_vault(self.vault_path)["vault_exit_standby_become_password"], SUDO_VALUE)
        # Вход на сервер идёт после последнего вопроса запуска и до записи inventory.
        self.assertEqual(self.untouched, [True] * len(self.untouched))
        self.assertIn("Войти пользователем ubuntu", self.questions()[-2])
        self.assertIn("Пароль sudo пользователя ubuntu", self.questions()[-1])
        # Ни в inventory, ни в журнале операций, ни в выводе пути к ключу нет лишнего следа.
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and keys not in path.parents:
                data = path.read_bytes()
                self.assertNotIn(str(key_file).encode(), data, path)
                self.assertNotIn(SUDO_VALUE.encode(), data, path)
        self.assertNotIn(SUDO_VALUE, text)


class WizardByKeyCase(wizard_base.WizardCase):
    """Мастер чистой установки, серверы которого открываются ключом владельца."""

    # Ответы «да/нет» во время входа на серверы: после всех остальных вопросов мастера.
    login_answers: list[str] = []

    def setUp(self) -> None:
        super().setUp()
        self.keys = Path(self.tmp.name) / "owner-keys"
        self.keys.mkdir()
        self.key_file = key_like_file(self.keys / "provider")
        self.installed: list[tuple] = []
        self.sudo = {"entry.invalid": SUDO_VALUE}

    def install_by_key(
        self, hidden: list[str], stub_for_root: bool = False, local_entry: bool = False, extra: tuple = ()
    ) -> None:
        def install(host, user, port, identity, public_key):
            self.installed.append((host, user, port, str(identity), public_key.name))
            if stub_for_root and user == "root":
                return 142, LOGIN_AS
            return 0, ""

        def verdict(host, _user, _port, _private_key, candidate):
            return ("ok", "") if candidate == self.sudo.get(host) else ("wrong", "пароль sudo не подошёл")

        def sudo_asks_nothing(host, *_rest):
            return host not in self.sudo

        self.install(
            wizard_base.NOTHING,
            local_entry=local_entry,
            hidden=hidden,
            patches=(
                mock.patch.object(deploy, "login_key_is_protected", return_value=False),
                mock.patch.object(deploy, "install_control_key", side_effect=install),
                mock.patch.object(deploy, "ssh_connection_works", return_value=True),
                mock.patch.object(deploy, "passwordless_sudo_works", side_effect=sudo_asks_nothing),
                mock.patch.object(deploy, "sudo_password_verdict", side_effect=verdict),
                *extra,
            ),
        )

    def hosts(self) -> dict:
        return {
            name: values
            for group in self.hosts_at_first_deploy["all"]["children"].values()
            for name, values in group["hosts"].items()
        }


class WizardByKeyTests(WizardByKeyCase):
    """Мастер чистой установки: удалённые ENTRY и EXIT открываются ключом владельца."""

    # Что владелец отвечает на вопросы о файле ключа ENTRY и EXIT.
    key_answers: list[str] = []
    exit_user = "deployer"

    def answers(self, resilience: list[str], local_entry: bool, profile: str) -> list[str]:
        lines = super().answers(resilience, local_entry, profile)
        lines[lines.index("deployer")] = self.exit_user
        at = lines.index(wizard_base.ADMIN_KEY)
        # Файлы ключей спрашиваются сразу после пустых паролей, а вопросов «для
        # sudo используется тот же пароль» при входе по ключу нет: у удалённого
        # ENTRY и у EXIT, а при локальном ENTRY - только у EXIT.
        sudo_questions = 1 if local_entry else 2
        lines = lines[:at] + self.key_answers + [wizard_base.ADMIN_KEY] + lines[at + 1 + sudo_questions:]
        # Последний ответ мастера - подтверждение проверки SSH после первого этапа.
        return lines[:-1] + self.login_answers + lines[-1:]

    def test_both_servers_are_taken_by_the_owner_key(self) -> None:
        self.key_answers = [str(self.key_file), str(self.key_file)]
        # Пустые пароли ENTRY и EXIT, затем пароль sudo пользователя ENTRY.
        self.install_by_key(["", "", SUDO_VALUE])
        self.assertEqual(self.bootstrapped, [])
        self.assertEqual(self.installed, [
            ("entry.invalid", "ubuntu", 22, str(self.key_file), "awg-iac-production.pub"),
            ("exit.invalid", "deployer", 2222, str(self.key_file), "awg-iac-production.pub"),
        ])
        hosts = self.hosts()
        # Первый deploy идёт управляющим ключом под пользователем хостера.
        self.assertEqual(hosts["entry-managed"]["ansible_user"], "ubuntu")
        self.assertEqual(hosts["entry-managed"]["ansible_ssh_private_key_file"],
                         str(self.home / ".ssh" / "awg-iac-production"))
        # Пароль sudo - там же, где раньше пароль SSH пользователя не root.
        self.assertEqual(hosts["entry-managed"]["ansible_become_password"], "{{ vault_entry_become_password }}")
        self.assertEqual(self.vault_at_first_deploy["vault_entry_become_password"], SUDO_VALUE)
        # У пользователя EXIT sudo пароль не спрашивает: хранить нечего.
        self.assertNotIn("ansible_become_password", hosts["exit-managed"])
        self.assertNotIn("vault_exit_become_password", self.vault_at_first_deploy)
        # После перехода на kalimera пароль пользователя хостера из Vault убран.
        self.assertNotIn("vault_entry_become_password", self.vault())
        self.assertEqual(self.load("hosts.yml")["all"]["children"]["entry"]["hosts"]["entry-managed"]["ansible_user"],
                         "kalimera")

    def test_usual_scheme_asks_for_the_key_of_the_exit_only(self) -> None:
        # Установщик запущен на самом ENTRY: по ключу открывается только EXIT.
        self.key_answers = [str(self.key_file)]
        self.sudo = {"exit.invalid": SUDO_VALUE}
        self.install_by_key(["", SUDO_VALUE], local_entry=True)
        self.assertEqual(self.bootstrapped, [])
        self.assertEqual(self.installed, [
            ("exit.invalid", "deployer", 2222, str(self.key_file), "awg-iac-production.pub"),
        ])
        hosts = self.hosts()
        self.assertEqual(hosts["entry-managed"]["ansible_connection"], "local")
        self.assertNotIn("ansible_become_password", hosts["entry-managed"])
        self.assertEqual(hosts["exit-managed"]["ansible_user"], "deployer")
        self.assertEqual(hosts["exit-managed"]["ansible_become_password"], "{{ vault_exit_become_password }}")
        self.assertEqual(self.vault_at_first_deploy["vault_exit_become_password"], SUDO_VALUE)
        self.assertNotIn("vault_exit_become_password", self.vault())

    def test_hint_stands_before_the_first_password_question(self) -> None:
        self.key_answers = [str(self.key_file), str(self.key_file)]
        self.install_by_key(["", "", SUDO_VALUE])
        self.assertIn(HINT, self.printed)
        self.assertIn("ssh-ed25519 AAAA fixture", self.printed)
        self.assertLess(self.printed.index(HINT), self.printed.index("Вставьте ПУБЛИЧНЫЙ ключ"))
        self.assertIn(f"Файл {self.key_file} для этого сервера больше не нужен", self.printed)

    def test_owner_key_leaves_no_trace_on_the_controller(self) -> None:
        self.key_answers = [str(self.key_file), str(self.key_file)]
        self.install_by_key(["", "", SUDO_VALUE])
        for path in sorted(Path(self.tmp.name).rglob("*")):
            if path.is_file() and self.keys not in path.parents:
                data = path.read_bytes()
                self.assertNotIn(str(self.key_file).encode(), data, path)
                self.assertNotIn(KEY_BODY.encode(), data, path)
                self.assertNotIn(SUDO_VALUE.encode(), data, path)
        for document in (self.vault_at_first_deploy, self.vault()):
            self.assertNotIn(str(self.key_file), str(document))
        self.assertIn(KEY_BODY, self.key_file.read_text(encoding="ascii"))
        self.assertEqual(stat.S_IMODE(self.key_file.stat().st_mode), 0o600)

    def test_two_enters_use_the_control_key_given_to_the_hoster(self) -> None:
        self.key_answers = ["", ""]
        self.install_by_key(["", "", SUDO_VALUE])
        self.assertEqual(self.installed, [])
        self.assertEqual(self.bootstrapped, [])
        self.assertEqual(self.hosts()["entry-managed"]["ansible_become_password"], "{{ vault_entry_become_password }}")
        self.assertIn("EXIT сервер: вход по управляющему ключу уже работает, пароль не нужен.", self.printed)

    def test_wrong_file_is_asked_again_and_the_answers_are_kept(self) -> None:
        absent = str(self.keys / "absent")
        self.key_answers = [absent, str(self.key_file), str(self.key_file)]
        self.install_by_key(["", "", SUDO_VALUE])
        self.assertIn(f"Не подходит: файла {absent} нет либо он недоступен.", self.printed)
        self.assertEqual(len(self.installed), 2)

    def test_server_that_asks_for_another_user_does_not_end_the_wizard(self) -> None:
        self.exit_user = "root"
        self.key_answers = [str(self.key_file), str(self.key_file)]
        self.login_answers = [""]
        self.install_by_key(["", "", SUDO_VALUE], stub_for_root=True)
        self.assertEqual([entry[:2] for entry in self.installed],
                         [("entry.invalid", "ubuntu"), ("exit.invalid", "root"), ("exit.invalid", "ubuntu")])
        self.assertIn("сервер просит входить пользователем ubuntu, а не root", self.printed)
        self.assertEqual(self.hosts()["exit-managed"]["ansible_user"], "ubuntu")


class WizardFrontByKeyTests(WizardByKeyCase):
    """Мастер чистой установки с FRONT: все три сервера открываются ключом владельца."""

    FRONT = "203.0.113.60"
    front_user = "frontuser"

    def answers(self, resilience: list[str], local_entry: bool, profile: str) -> list[str]:
        key = str(self.key_file)
        return [
            # Серверы: удалённый ENTRY, EXIT, отдельный FRONT и пользователи SSH.
            "n", "entry.invalid", "exit.invalid", "y", self.FRONT, "ubuntu", "deployer", self.front_user,
            # Текущие и новые порты SSH трёх серверов, порты AWG.
            "22", "2222", "22", "56777", "56778", "56779", "", "", "39744", "",
            # Файлы ключей ENTRY, EXIT и FRONT после пустых паролей, затем ключ администратора.
            key, key, key, wizard_base.ADMIN_KEY,
            # RU-трафик напрямую; FRONT: домен, почта, прямой режим, без сайта, цель REALITY.
            "1", "front.example.com", "owner@example.com", "1", "n", "1",
            "n", "y", "y", "exit.invalid", "entry.invalid",
            *resilience,
            "vpn-user", profile, "10.66.0.0/24", "10.67.0.0/24", "10.68.0.0/24", "10.77.0.0/24",
            # Вопросы входа на серверы и подтверждение проверки SSH после первого этапа.
            *self.login_answers, "y",
        ]

    def install_with_front(self, stub_for_root: bool = False) -> dict:
        self.sudo = {"entry.invalid": SUDO_VALUE, self.FRONT: SUDO_VALUE}
        # Пустые пароли трёх серверов, затем пароли sudo пользователей ENTRY и FRONT.
        self.install_by_key(
            ["", "", "", SUDO_VALUE, SUDO_VALUE], stub_for_root=stub_for_root,
            extra=(mock.patch.object(deploy, "probe_reality_dest", return_value=True),),
        )
        return self.hosts()

    def test_front_is_taken_by_the_owner_key_with_a_sudo_password(self) -> None:
        hosts = self.install_with_front()
        self.assertEqual(self.bootstrapped, [])
        self.assertEqual(self.installed, [
            ("entry.invalid", "ubuntu", 22, str(self.key_file), "awg-iac-production.pub"),
            ("exit.invalid", "deployer", 2222, str(self.key_file), "awg-iac-production.pub"),
            (self.FRONT, "frontuser", 22, str(self.key_file), "awg-iac-production.pub"),
        ])
        # Первый deploy идёт на FRONT управляющим ключом под пользователем хостера,
        # с его паролем sudo из Vault.
        front = hosts["front-managed"]
        self.assertEqual(front["ansible_user"], "frontuser")
        self.assertEqual(front["ansible_ssh_private_key_file"], str(self.home / ".ssh" / "awg-iac-production"))
        self.assertEqual(front["ansible_become_password"], "{{ vault_front_become_password }}")
        self.assertEqual(self.vault_at_first_deploy["vault_front_become_password"], SUDO_VALUE)
        # У пользователя EXIT sudo пароль не спрашивает: хранить нечего.
        self.assertNotIn("ansible_become_password", hosts["exit-managed"])
        # После перехода на kalimera пароль пользователя хостера из Vault убран.
        self.assertNotIn("vault_front_become_password", self.vault())
        self.assertIn("FRONT сервер: пароль sudo проверен.", self.printed)

    def test_front_is_taken_as_the_user_the_server_names(self) -> None:
        # Облачный образ: для FRONT назван root, сервер просит войти пользователем ubuntu.
        self.front_user = "root"
        self.login_answers = [""]
        hosts = self.install_with_front(stub_for_root=True)
        self.assertEqual([entry[:2] for entry in self.installed], [
            ("entry.invalid", "ubuntu"), ("exit.invalid", "deployer"), (self.FRONT, "root"), (self.FRONT, "ubuntu"),
        ])
        self.assertEqual(hosts["front-managed"]["ansible_user"], "ubuntu")
        self.assertEqual(hosts["front-managed"]["ansible_become_password"], "{{ vault_front_become_password }}")
        self.assertEqual(self.vault_at_first_deploy["vault_front_become_password"], SUDO_VALUE)


class LocalEntryAsOrdinaryUserTests(wizard_base.WizardCase):
    """ENTRY на этой машине ставится от root: мастер говорит об этом сразу, а не после всех вопросов."""

    def test_wizard_stops_at_the_first_answer_and_names_the_command(self) -> None:
        asked: list[str] = []
        with self.assertRaises(SystemExit) as stopped:
            self.install(wizard_base.NOTHING, local_entry=True, patches=(
                mock.patch.object(deploy, "require_root_for_local_entry", side_effect=REAL_ROOT_CHECK),
                mock.patch.object(deploy.os, "geteuid", return_value=1000),
                # Следующий вопрос мастера - адрес EXIT: до него дело не доходит.
                mock.patch.object(deploy, "prompt", side_effect=lambda label, *_rest: asked.append(label)),
            ))
        self.assertEqual(asked, [])
        self.assertIn("ENTRY сервер на этой машине устанавливается от root", str(stopped.exception))
        self.assertTrue(str(stopped.exception).endswith(f"sudo -H {self.repo.resolve() / 'deploy'}"))
        self.assertFalse(self.production.exists())

    def test_root_goes_on_with_the_wizard(self) -> None:
        with mock.patch.object(deploy.os, "geteuid", return_value=0):
            self.assertIsNone(deploy.require_root_for_local_entry(self.repo))
        with mock.patch.object(deploy.os, "geteuid", return_value=1000), self.assertRaises(SystemExit):
            deploy.require_root_for_local_entry(self.repo)

    def test_check_stands_right_after_the_answer_about_this_machine(self) -> None:
        source = DEPLOY_PATH.read_text(encoding="utf-8")
        answer = source.index('local_entry = prompt_bool("Установить ENTRY сервер на этой машине", False)')
        check = source.index("require_root_for_local_entry(repo)", answer)
        self.assertLess(check, source.index('prompt("IP-адрес или DNS-имя EXIT сервера")', answer))


@unittest.skipUnless(LINUX and BASH, "нужен bash")
class InstallScriptTests(unittest.TestCase):
    """install.sh, запущенный обычным пользователем, сам продолжает работу от root через sudo."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.calls = self.dir / "calls"
        self.target = self.dir / "target"
        self.script = (ROOT / "install.sh").read_text(encoding="utf-8")

    def tool(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text("#!/bin/bash\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def stand(self, become_root: bool) -> None:
        """Подмены sudo, apt-get и git. become_root - sudo даёт uid 0 (своё пространство пользователей).

        Как настоящий sudo, подмена закрывает все дескрипторы, кроме стандартных:
        сценарий, открытый оболочкой как /dev/fd/N, после неё недоступен.
        """
        run = 'exec unshare -Ur "$@"' if become_root else 'exec "$@"'
        self.tool("sudo", f'printf "%s\\n" "$@" > {self.dir}/sudo.args\necho call >> {self.dir}/sudo.count\n'
                          f'[ "$1" = -H ] && shift\n'
                          'for number in {3..254}; do eval "exec $number>&-"; done\n'
                          f'{run}\n')
        self.tool("apt-get", f'echo "apt-get $*" >> {self.calls}\n')
        # Подмена мастера установки говорит, достался ли ему терминал.
        self.tool("git", f'echo "git as $EUID: $*" >> {self.calls}\ntarget="${{@: -1}}"\nmkdir -p "$target"\n'
                         f'cp {ROOT}/VERSION "$target/VERSION"\n'
                         'printf "#!/bin/bash\\n[ -t 0 ] && echo wizard-has-a-terminal\\n" > "$target/deploy"\n')

    def run_script(self, *, piped: bool = False, form: str = "", terminal: bool = False, path: str | None = None,
                   environment: dict | None = None, prefix: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
        """Запустить install.sh: файлом, стандартным вводом (piped) либо способом form.

        form: text - bash -c "$(curl ...)", substitution - bash <(curl ...), sourced -
        bash -c 'source /dev/stdin'. terminal - стандартный ввод - терминал, как у
        владельца за клавиатурой.
        """
        version = "v" + (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        env = {"PATH": path or f"{self.bin}:/usr/bin:/bin", "KALIMERA_VERSION": version,
               "KALIMERA_DIR": str(self.target), **(environment or {})}
        script_path = str(ROOT / "install.sh")
        argv = {
            "": [BASH] if piped else [BASH, script_path],
            "text": [BASH, "-c", self.script],
            "substitution": [BASH, "-c", 'exec "$0" <(cat "$1")', BASH, script_path],
            "sourced": [BASH, "-c", "source /dev/stdin"],
        }[form]
        typed = self.script if piped or form == "sourced" else ""
        # Без управляющего терминала: мастеру установки отвечать некому, и сценарий говорит об этом сам.
        options = dict(text=True, capture_output=True, env=env, start_new_session=True, check=False)
        if not terminal:
            return subprocess.run([*prefix, *argv], input=typed, timeout=120, **options)
        import pty

        master, slave = pty.openpty()
        try:
            # Оболочка root без сценария ждала бы команд на этом терминале: срок короткий.
            return subprocess.run([*prefix, *argv], stdin=slave, timeout=30, **options)
        finally:
            os.close(master)
            os.close(slave)

    def sudo_arguments(self) -> list[str]:
        return (self.dir / "sudo.args").read_text(encoding="utf-8").splitlines()

    def test_piped_script_goes_on_as_root_and_keeps_the_version_and_directory(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("тест запущен от root: переключения нет")
        self.stand(become_root=False)
        result = self.run_script(piped=True)
        version = "v" + (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(self.sudo_arguments(), [
            "-H", "env", "KALIMERA_INSTALL_AS_ROOT=1", f"KALIMERA_VERSION={version}",
            f"KALIMERA_DIR={self.target}", "bash", "-s", "--",
        ])
        self.assertIn("переключение через sudo", result.stdout)
        # Продолжение сценария дочитано из того же ввода второй оболочкой. Подмена sudo
        # прав не дала: второй раз sudo не зовётся, сценарий останавливается.
        self.assertEqual((self.dir / "sudo.count").read_text(encoding="utf-8").count("call"), 1)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Ошибка: запустите установку от root", result.stderr)
        self.assertFalse(self.calls.exists())

    def test_script_file_is_started_again_under_sudo(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("тест запущен от root: переключения нет")
        self.stand(become_root=False)
        self.run_script(piped=False, environment={"KALIMERA_VERSION": "", "KALIMERA_DIR": ""})
        # Переменные, которых владелец не задавал, не передаются: действуют значения сценария.
        self.assertEqual(self.sudo_arguments(), [
            "-H", "env", "KALIMERA_INSTALL_AS_ROOT=1", "bash", str(ROOT / "install.sh"),
        ])

    # Другие привычные способы запуска: bash -c "$(curl ...)" без терминала и с
    # терминалом на стандартном вводе и bash <(curl ...).
    OTHER_WAYS = (("text", False), ("text", True), ("substitution", False))

    def test_other_usual_ways_to_start_the_script_go_on_as_root_too(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("тест запущен от root: переключения нет")
        self.stand(become_root=False)
        version = "v" + (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for form, terminal in self.OTHER_WAYS:
            with self.subTest(form=form, terminal=terminal):
                (self.dir / "sudo.count").unlink(missing_ok=True)
                try:
                    result = self.run_script(form=form, terminal=terminal)
                except subprocess.TimeoutExpired:
                    self.fail("оболочка root осталась без сценария и ждёт команд на терминале")
                # Сценарий передаётся второй оболочке стандартным вводом: дескриптор
                # /dev/fd/N sudo закрыл бы, а текст из bash -c в файле не лежит.
                self.assertEqual(self.sudo_arguments(), [
                    "-H", "env", "KALIMERA_INSTALL_AS_ROOT=1", f"KALIMERA_VERSION={version}",
                    f"KALIMERA_DIR={self.target}", "bash", "-s", "--",
                ])
                self.assertIn("переключение через sudo", result.stdout)
                # Вторая оболочка сценарий получила и выполнила. Подмена sudo прав не
                # дала, поэтому он остановился сам, и второй раз sudo не зовётся.
                self.assertEqual((self.dir / "sudo.count").read_text(encoding="utf-8").count("call"), 1)
                self.assertEqual(result.returncode, 1)
                self.assertIn("Ошибка: запустите установку от root", result.stderr)

    def test_installation_runs_to_the_wizard_in_the_other_ways_too(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("тест запущен от root: переключения нет")
        self.userns_root()
        self.stand(become_root=True)
        version = "v" + (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for number, (form, terminal) in enumerate(self.OTHER_WAYS):
            with self.subTest(form=form, terminal=terminal):
                target = self.dir / f"target-{number}"
                self.calls.unlink(missing_ok=True)
                try:
                    result = self.run_script(form=form, terminal=terminal, environment={"KALIMERA_DIR": str(target)})
                except subprocess.TimeoutExpired:
                    self.fail("оболочка root осталась без сценария и ждёт команд на терминале")
                calls = self.calls.read_text(encoding="utf-8") if self.calls.exists() else ""
                self.assertIn(f"git as 0: clone --depth 1 --branch {version}", calls)
                self.assertTrue(calls.rstrip().endswith(str(target)))
                self.assertIn(f"Запуск KalimeraWG {version}", result.stdout)
                if terminal:
                    # Стандартный ввод оболочки root занят текстом сценария, но мастер
                    # установки получает терминал владельца: прежняя обработка /dev/tty.
                    self.assertIn("wizard-has-a-terminal", result.stdout)
                else:
                    self.assertIn("мастеру установки нужен терминал", result.stderr)

    def test_unknown_way_to_start_the_script_is_refused_with_the_command_to_run(self) -> None:
        # Сценарий прочитан командой source из стандартного ввода: его текста у
        # оболочки уже нет, и оболочка root получила бы пустой ввод.
        if os.geteuid() == 0:
            self.skipTest("тест запущен от root: переключения нет")
        self.stand(become_root=False)
        result = self.run_script(form="sourced")
        self.assertEqual(result.returncode, 1)
        self.assertIn("продолжить её через sudo при таком способе запуска нельзя", result.stderr)
        self.assertIn("«sudo -i»", result.stderr)
        self.assertFalse((self.dir / "sudo.count").exists())
        self.assertNotIn("переключение через sudo", result.stdout)
        self.assertFalse(self.target.exists())

    def test_without_sudo_the_script_says_what_to_do(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("тест запущен от root: переключения нет")
        empty = self.dir / "empty"
        empty.mkdir()
        for piped in (True, False):
            result = self.run_script(piped=piped, path=str(empty))
            self.assertEqual(result.returncode, 1)
            self.assertIn("команды sudo на этом сервере нет", result.stderr)
            self.assertIn("«su -»", result.stderr)
            self.assertFalse(self.target.exists())

    def userns_root(self) -> None:
        """Пропустить тест там, где обычному пользователю не дают uid 0 в своём пространстве."""
        unshare = shutil.which("unshare")
        if not unshare or subprocess.run(
            [unshare, "-Ur", "true"], capture_output=True, timeout=30, check=False
        ).returncode != 0:
            self.skipTest("пространство пользователей с uid 0 недоступно")

    def test_installation_runs_to_the_wizard_after_the_switch(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("тест запущен от root: переключения нет")
        self.userns_root()
        self.stand(become_root=True)
        result = self.run_script(piped=True)
        calls = self.calls.read_text(encoding="utf-8")
        version = "v" + (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertIn("apt-get -o Acquire::Retries=5 -o DPkg::Lock::Timeout=600 update", calls)
        self.assertIn(f"git as 0: clone --depth 1 --branch {version}", calls)
        self.assertTrue(calls.rstrip().endswith(str(self.target)))
        # Дальше нужен терминал владельца: прежняя обработка /dev/tty на месте.
        self.assertIn(f"Запуск KalimeraWG {version}", result.stdout)
        self.assertIn("мастеру установки нужен терминал", result.stderr)
        self.assertEqual((self.dir / "sudo.count").read_text(encoding="utf-8").count("call"), 1)

    def test_root_is_not_sent_through_sudo(self) -> None:
        self.userns_root()
        self.stand(become_root=True)
        result = self.run_script(piped=True, prefix=(shutil.which("unshare"), "-Ur"))
        self.assertFalse((self.dir / "sudo.count").exists())
        self.assertNotIn("переключение через sudo", result.stdout)
        self.assertIn("git as 0: clone", self.calls.read_text(encoding="utf-8"))

    def test_switch_stands_before_everything_else_in_the_script(self) -> None:
        # Оболочка root дочитывает сценарий с места после блока переключения: всё,
        # что нужно остальному сценарию, должно стоять ниже блока.
        switch = self.script.index("exec sudo -H env")
        end = self.script.index("\nfi\n", switch)
        for needed in ("set -Eeuo pipefail", "readonly REPOSITORY_URL=", "fail() {"):
            self.assertGreater(self.script.index(needed), end, needed)
        self.assertEqual(self.script.count("(( EUID == 0 )) || fail 'запустите установку от root'"), 1)


class StandSshd:
    """Настоящий sshd «нового сервера»: свой ключ узла, свой домашний каталог и подмена sudo."""

    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.user = getpass.getuser()
        self.port = free_port()
        self.home = directory / "server-home"
        (self.home / ".ssh").mkdir(parents=True, mode=0o700)
        self.authorized = self.home / ".ssh" / "authorized_keys"
        self.known_hosts = directory / "known_hosts"
        self.host_key = real_key(directory / "host_key")
        tools = directory / "server-bin"
        tools.mkdir()
        # Подмена sudo на «сервере»: без пароля отказывает, с -S читает его со стандартного ввода.
        sudo = tools / "sudo"
        sudo.write_text(
            "#!/bin/sh\n"
            "for argument in \"$@\"; do\n"
            "    [ \"$argument\" = -n ] && { echo 'sudo: a password is required' >&2; exit 1; }\n"
            "done\n"
            "IFS= read -r password\n"
            f"[ \"$password\" = '{SUDO_VALUE}' ] && exit 0\n"
            "echo 'Sorry, try again.' >&2\n"
            "echo 'sudo: 1 incorrect password attempt' >&2\n"
            "exit 1\n",
            encoding="utf-8",
        )
        sudo.chmod(0o755)
        self.config = directory / "sshd_config"
        # Сеанс получает домашний каталог стенда: команда установщика пишет в
        # ~/.ssh/authorized_keys, и настоящий каталог пользователя остаётся нетронутым.
        self.config.write_text(
            f"ListenAddress 127.0.0.1:{self.port}\nHostKey {self.host_key}\nPidFile {directory / 'sshd.pid'}\n"
            f"AuthorizedKeysFile {self.authorized}\nStrictModes no\nUsePAM no\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
            f"AllowUsers {self.user}\nSetEnv HOME={self.home} PATH={tools}:/usr/bin:/bin\nLogLevel ERROR\n",
            encoding="utf-8",
        )
        self.process: subprocess.Popen | None = None

    def start(self) -> bool:
        self.process = subprocess.Popen(
            [SSHD, "-D", "-e", "-f", str(self.config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        deadline = time.time() + 15
        while time.time() < deadline and self.process.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=1):
                    return True
            except OSError:
                time.sleep(0.1)
        return False

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None


@unittest.skipUnless(LINUX and SSHD and SSH and KEYGEN, "нужны настоящие ssh, sshd и ssh-keygen на Linux")
class RealOpenSshTests(unittest.TestCase):
    """Вход ключом владельца настоящим ssh на настоящий sshd; sshpass не нужен."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.owner = real_key(self.dir / "owner")
        self.control = real_key(self.dir / "control")
        self.control_public = Path(f"{self.control}.pub")
        self.server = StandSshd(self.dir)
        self.addCleanup(self.server.stop)
        if not self.server.start():
            self.skipTest("sshd не запустился от этого пользователя")
        self.memory = self.dir / "memory"
        self.memory.mkdir()
        self.calls: list[tuple[list[str], dict]] = []
        real = subprocess.run
        known = ["-F", "/dev/null", "-o", f"UserKnownHostsFile={self.server.known_hosts}"]

        def run(argv, **options):
            # Тот же вызов ssh, только без настроек и известных узлов пользователя, от имени которого идёт тест.
            self.calls.append(([str(item) for item in argv], options))
            return real([argv[0], *known, *argv[1:]] if Path(str(argv[0])).name == "ssh" else argv, **options)

        for patcher in (
            mock.patch.object(deploy.subprocess, "run", side_effect=run),
            mock.patch.object(deploy, "login_key_scratch_directory", return_value=str(self.memory)),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def allow(self, *lines: str, newline: bool = True) -> None:
        self.server.authorized.write_text("\n".join(lines) + ("\n" if newline else ""), encoding="utf-8")
        self.server.authorized.chmod(0o600)

    def authorized(self) -> list[str]:
        return self.server.authorized.read_text(encoding="utf-8").splitlines()

    def login(self, key: object, *, hidden: tuple[str, ...] = (), again: tuple = (), decisions: tuple = ()) -> object:
        secrets_, keys, answers = iter(hidden), iter(again), iter(decisions)
        self.hidden_questions: list[str] = []
        self.yes_no_questions: list[str] = []

        def secret(label):
            self.hidden_questions.append(label)
            return next(secrets_)

        def decide(label, _default=True):
            self.yes_no_questions.append(label)
            return next(answers)

        def given_again(*_server_state):
            return next(keys)

        with mock.patch.object(deploy, "prompt_secret", side_effect=secret), \
                mock.patch.object(deploy, "prompt_bool", side_effect=decide), \
                mock.patch.object(deploy, "ask_login_key", side_effect=given_again), \
                mock.patch("builtins.print") as printed:
            try:
                result: object = deploy.new_server_login(
                    "127.0.0.1", self.server.user, self.server.port, "", self.control_public, self.control,
                    "новый сервер", key,
                )
            except SystemExit as stopped:
                result = stopped
        self.printed = "\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        return result

    def expected(self) -> tuple[str, str]:
        """Обычному пользователю sudo стенда даёт права по паролю; root он не нужен."""
        return (self.server.user, "" if self.server.user == "root" else SUDO_VALUE)

    def assert_secret_never_in_arguments(self, secret: str) -> None:
        for argv, options in self.calls:
            self.assertNotIn(secret, " ".join(argv))
            self.assertNotIn(secret, " ".join((options.get("env") or {}).values()))

    def test_login_with_a_key_file_installs_the_control_key_and_it_opens_the_server(self) -> None:
        owner_public = Path(f"{self.owner}.pub").read_text(encoding="ascii").strip()
        # Последняя строка без перевода строки: новый ключ не должен с ней склеиться.
        self.allow(owner_public, newline=False)
        before = (self.owner.read_bytes(), stat.S_IMODE(self.owner.stat().st_mode))
        # Управляющий ключ сервер ещё не принимает.
        self.assertFalse(deploy.ssh_connection_works("127.0.0.1", self.server.user, self.server.port, self.control))

        result = self.login(deploy.LoginKey(self.owner), hidden=(SUDO_VALUE,))

        self.assertEqual(result, self.expected())
        control_public = self.control_public.read_text(encoding="ascii").strip()
        self.assertEqual(self.authorized(), [owner_public, control_public])
        self.assertTrue(deploy.ssh_connection_works("127.0.0.1", self.server.user, self.server.port, self.control))
        # Повторный вход ничего не дописывает.
        self.assertEqual(self.login(deploy.LoginKey(self.owner), hidden=(SUDO_VALUE,)), self.expected())
        self.assertEqual(self.authorized(), [owner_public, control_public])
        # Ключ владельца установщик не менял, пароль sudo в аргументы не попадал.
        self.assertEqual((self.owner.read_bytes(), stat.S_IMODE(self.owner.stat().st_mode)), before)
        self.assert_secret_never_in_arguments(SUDO_VALUE)
        self.assertIn(f"Файл {self.owner} для этого сервера больше не нужен", self.printed)
        # Вход шёл названным ключом, и никаким другим.
        first = next(argv for argv, _options in self.calls if deploy.INSTALL_CONTROL_KEY_COMMAND in argv)
        self.assertEqual(first[first.index("-i") + 1], str(self.owner))
        self.assertIn("IdentitiesOnly=yes", first)

    def test_wrong_sudo_password_is_refused_by_the_server_and_asked_again(self) -> None:
        if self.server.user == "root":
            self.skipTest("тест запущен от root: sudo не нужен")
        self.allow(Path(f"{self.owner}.pub").read_text(encoding="ascii").strip())
        result = self.login(deploy.LoginKey(self.owner), hidden=("not this one", SUDO_VALUE))
        self.assertEqual(result, (self.server.user, SUDO_VALUE))
        self.assertEqual(len(self.hidden_questions), 2)
        self.assertIn("пароль sudo не подошёл", self.printed)
        self.assert_secret_never_in_arguments("not this one")

    def test_key_with_a_passphrase_opens_the_server_and_leaves_no_copy(self) -> None:
        locked = real_key(self.dir / "locked", PHRASE)
        self.allow(Path(f"{locked}.pub").read_text(encoding="ascii").strip())
        before = locked.read_bytes()
        result = self.login(deploy.LoginKey(locked, PHRASE), hidden=(SUDO_VALUE,))
        self.assertEqual(result, self.expected())
        self.assertIn(self.control_public.read_text(encoding="ascii").strip(), self.authorized())
        # Файл владельца прежний и защищён, копии без фразы не осталось, фраза не в аргументах.
        self.assertEqual(locked.read_bytes(), before)
        self.assertIs(deploy.login_key_is_protected(locked), True)
        self.assertEqual(list(self.memory.iterdir()), [])
        self.assert_secret_never_in_arguments(PHRASE)
        # ssh получил копию ключа из каталога в памяти, а не файл владельца.
        first = next(argv for argv, _options in self.calls if deploy.INSTALL_CONTROL_KEY_COMMAND in argv)
        self.assertTrue(first[first.index("-i") + 1].startswith(str(self.memory)))

    def test_key_the_server_does_not_know_changes_nothing(self) -> None:
        owner_public = Path(f"{self.owner}.pub").read_text(encoding="ascii").strip()
        self.allow(owner_public)
        stranger = real_key(self.dir / "stranger")
        result = self.login(deploy.LoginKey(stranger), again=(None, None))
        self.assertIsInstance(result, SystemExit)
        self.assertIn(f"сервер не принимает этот ключ для пользователя {self.server.user}", self.printed)
        self.assertIn("не принимает управляющий ключ", str(result))
        self.assertTrue(str(result).endswith("Ничего не изменено."))
        self.assertEqual(self.authorized(), [owner_public])

    def test_cloud_image_reply_is_understood_for_both_keys(self) -> None:
        # Так образы Ubuntu в облаках отвечают на вход root: ключ принят, команда заменена.
        stub = ('no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo \'Please login as the user '
                '\\"clouduser\\" rather than the user \\"root\\".\';echo;exit 142"')
        owner_public = Path(f"{self.owner}.pub").read_text(encoding="ascii").strip()
        control_public = self.control_public.read_text(encoding="ascii").strip()
        self.allow(f"{stub} {owner_public}", f"{stub} {control_public}")
        result = self.login(deploy.LoginKey(self.owner), decisions=(False, False), again=(None, None))
        self.assertIsInstance(result, SystemExit)
        asks = f"сервер просит входить пользователем clouduser, а не {self.server.user}"
        # И вход ключом владельца, и проверка управляющего ключа называют причину.
        self.assertIn("не открылся вашим ключом (", self.printed)
        self.assertEqual(self.printed.count(asks) + str(result).count(asks), 3)
        self.assertEqual(self.yes_no_questions, ["Войти пользователем clouduser"] * 2)
        self.assertEqual(self.authorized(), [f"{stub} {owner_public}", f"{stub} {control_public}"])

    def agent_with(self, key: Path) -> None:
        """Свой ssh-agent с ключом владельца: так выглядит вход на ENTRY с пересылкой агента (ssh -A)."""
        if not (AGENT and ADD):
            self.skipTest("нужны ssh-agent и ssh-add")
        sock = self.dir / "agent.sock"
        agent = subprocess.Popen([AGENT, "-D", "-a", str(sock)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(agent.wait, 10)
        self.addCleanup(agent.terminate)
        deadline = time.time() + 15
        while not sock.exists() and time.time() < deadline and agent.poll() is None:
            time.sleep(0.1)
        if not sock.exists():
            self.skipTest("ssh-agent не запустился")
        REAL_RUN([ADD, str(key)], env={**os.environ, "SSH_AUTH_SOCK": str(sock)}, capture_output=True,
                 timeout=30, check=True)
        patcher = mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": str(sock)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_key_in_the_agent_does_not_pass_for_the_control_key(self) -> None:
        # Сервер знает только ключ владельца, и тот же ключ лежит в ssh-agent. Два
        # Enter значат «управляющий ключ уже на сервере», но его там нет.
        owner_public = Path(f"{self.owner}.pub").read_text(encoding="ascii").strip()
        self.allow(owner_public)
        self.agent_with(self.owner)
        # Стенд годится: обычный вызов ssh агент использует, и сервер открывается.
        self.assertTrue(deploy.ssh_connection_works("127.0.0.1", self.server.user, self.server.port, self.control))
        self.assertFalse(
            deploy.ssh_connection_works("127.0.0.1", self.server.user, self.server.port, self.control, "", None, True)
        )
        result = self.login(None, again=(None, None))
        self.assertIsInstance(result, SystemExit)
        self.assertIn("не принимает управляющий ключ", str(result))
        self.assertTrue(str(result).endswith("Ничего не изменено."))
        self.assertNotIn("вход по управляющему ключу уже работает", self.printed)
        self.assertEqual(self.authorized(), [owner_public])

    def test_key_written_where_sshd_does_not_read_is_not_called_installed(self) -> None:
        # sshd читает ключи из другого файла: управляющий ключ записан в
        # ~/.ssh/authorized_keys, но сервер по нему не пускает. С ключом владельца в
        # ssh-agent проверка не должна пройти за счёт агента.
        owner_public = Path(f"{self.owner}.pub").read_text(encoding="ascii").strip()
        elsewhere = self.dir / "keys-elsewhere"
        elsewhere.write_text(owner_public + "\n", encoding="ascii")
        elsewhere.chmod(0o600)
        self.server.stop()
        self.server.config.write_text(
            self.server.config.read_text(encoding="utf-8").replace(
                f"AuthorizedKeysFile {self.server.authorized}", f"AuthorizedKeysFile {elsewhere}"
            ),
            encoding="utf-8",
        )
        if not self.server.start():
            self.skipTest("sshd не запустился от этого пользователя")
        self.agent_with(self.owner)
        result = self.login(deploy.LoginKey(self.owner), again=(None, None))
        self.assertIsInstance(result, SystemExit)
        self.assertNotIn("вход по нему проверен", self.printed)
        self.assertNotIn("больше не нужен", self.printed)
        self.assertIn("AuthorizedKeysFile", self.printed)
        self.assertIn("остался управляющий ключ каскада", str(result))
        control_public = self.control_public.read_text(encoding="ascii").strip()
        self.assertEqual(self.authorized(), [control_public])
        self.assertEqual(elsewhere.read_text(encoding="ascii"), owner_public + "\n")


class TextTests(unittest.TestCase):
    """Слова установщика и документации о первом входе соответствуют тому, что он делает."""

    def setUp(self) -> None:
        self.source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")

    def test_no_password_question_demands_a_password_any_more(self) -> None:
        for gone in (
            "Начальные пароли SSH удалённых серверов не могут быть пустыми",
            "Начальный пароль SSH FRONT не может быть пустым",
            "Начальный пароль нового FRONT не может быть пустым",
            "Пароли нужны только для bootstrap",
            "Enter - на сервере уже стоит управляющий ключ): \"",
        ):
            self.assertNotIn(gone, self.source)

    def test_every_first_password_question_leads_to_the_key_question(self) -> None:
        questions = [found.start() for found in re.finditer(r'prompt_secret\(\s*"Пароль SSH ', self.source)]
        # ENTRY, EXIT и FRONT в мастере, --enable-front, резервный и третий EXIT,
        # --replace-exit, --replace-front, восстановление FRONT, запас EXIT.
        self.assertEqual(len(questions), 10)
        for index in questions:
            piece = self.source[index:index + 420]
            self.assertIn(f"{PASSWORD_QUESTION}): ", piece, piece[:80])
            self.assertIn("ask_login_key()", piece, piece[:80])

    def test_hint_names_both_ways_to_log_in_by_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            public = Path(directory) / "control.pub"
            public.write_text("ssh-ed25519 AAAAstand control\n", encoding="ascii")
            with mock.patch("builtins.print") as printed:
                deploy.show_control_key_hint(public)
                lines = [call.args[0] for call in printed.call_args_list]
            self.assertIn(HINT, lines[0])
            self.assertIn("файл закрытого ключа", lines[0])
            self.assertIn("Пользователь может быть не root", lines[0])
            self.assertIn("укажите при создании сервера", lines[1])
            # Ключ стоит с начала строки: с отступом настоящий ключ не помещался
            # в окно в 100 столбцов и переносился посреди имени.
            self.assertEqual(lines[2], "ssh-ed25519 AAAAstand control")
            # Управляющей пары ещё нет: о входе своим ключом сказано всё равно.
            with mock.patch("builtins.print") as printed:
                deploy.show_control_key_hint(Path(directory) / "absent.pub")
            self.assertEqual(len(printed.call_args_list), 1)
            self.assertIn(HINT, printed.call_args_list[0].args[0])

    def test_long_message_is_wrapped_by_words_in_a_terminal_only(self) -> None:
        # Строку длиннее окна терминал переносит посреди слова. В терминале
        # установщик переносит её сам, по словам; в файл и журнал она идёт одной
        # строкой, как раньше: по тексту её ищут.
        message = (
            "резервный EXIT: управляющий ключ установлен, вход по нему проверен. Файл "
            "/root/.ssh/hoster_ed25519 для этого сервера больше не нужен: если он положен на ENTRY "
            "для установки, удалите его."
        )
        key = "ssh-ed25519 " + "A" * 150 + " control"

        class Stream(io.StringIO):
            def __init__(self, terminal: bool) -> None:
                super().__init__()
                self.terminal = terminal

            def isatty(self) -> bool:
                return self.terminal

        def shown(text: str, terminal: bool) -> list[str]:
            with mock.patch.object(deploy.sys, "stdout", Stream(terminal)), \
                    mock.patch("builtins.print") as printed:
                deploy.say(text)
            return [line for call in printed.call_args_list for line in call.args[0].split("\n")]

        for width in (60, 100):
            with self.subTest(width=width), mock.patch.object(deploy, "ui_width", return_value=width - 1):
                lines = shown(message, True)
                self.assertGreater(len(lines), 1)
                self.assertTrue(all(len(line) < width for line in lines), lines)
                # Ни одно слово не разорвано, и текст тот же.
                self.assertEqual(" ".join(lines).split(), message.split())
                # Слово длиннее окна не режется: его переносит сам терминал.
                self.assertIn("A" * 150, " ".join(shown(key, True)).split())
        self.assertEqual(shown(message, False), [message])

    def test_wizard_creates_the_control_key_before_it_shows_the_hint(self) -> None:
        section = self.source.index('"БЕЗОПАСНЫЙ ДОСТУП",')
        created = self.source.index("ensure_control_key(ssh_private)", section)
        hint = self.source.index("show_control_key_hint(ssh_public)", section)
        first_question = self.source.index('prompt_secret("Пароль SSH ENTRY сервера', section)
        self.assertLess(created, hint)
        self.assertLess(hint, first_question)

    def test_control_key_pair_is_created_once(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory) / ".ssh" / "awg-iac-production"

            def keygen(argv, **_options):
                Path(argv[argv.index("-f") + 1]).write_text("stand\n", encoding="ascii")

            with mock.patch.object(deploy, "require_command", side_effect=lambda name: name), \
                    mock.patch.object(deploy, "run", side_effect=keygen) as run:
                deploy.ensure_control_key(private)
                deploy.ensure_control_key(private)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][:4], ["ssh-keygen", "-q", "-t", "ed25519"])
            self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(private.parent.stat().st_mode), 0o700)

    def test_documents_describe_the_login_by_key(self) -> None:
        # Документы длинные: при отказе называется файл, а не его текст.
        for name, phrase, old_release in (
            ("README.md", "файл закрытого ключа", "**Выпуск 4.0.0 и раньше.**"),
            ("docs/install.md", "файл закрытого ключа", "**Выпуск 4.0.0 и раньше.**"),
            ("README.en.md", "private key file", "**Release 4.0.0 and earlier.**"),
            ("docs/install.en.md", "private key file", "**Release 4.0.0 and earlier.**"),
        ):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertTrue(phrase in text, name)
            # Команда установки в этих документах ставит закреплённый выпуск, а вход
            # по ключу появился после 4.0.0. Прежний обход - включить на сервере вход
            # root по паролю - остаётся только для такого выпуска: под своей пометкой
            # и после описания входа по ключу.
            self.assertEqual(text.count(old_release), 1, name)
            fallback = text.index(old_release)
            self.assertLess(text.index(phrase), fallback, name)
            self.assertTrue("01-bootstrap.conf" in text[fallback:], name)
            self.assertFalse("01-bootstrap.conf" in text[:fallback], name)
            self.assertFalse("sudo passwd root" in text[:fallback], name)
            # О том, что вход по ключу есть не во всех выпусках, сказано до команды установки.
            self.assertLess(fallback, text.index("/install.sh | bash"), name)
        guide = (ROOT / "docs/interactive-deploy.md").read_text(encoding="utf-8")
        self.assertIn("файл закрытого ключа", guide)
        self.assertNotIn("01-bootstrap.conf", guide)
        for name in ("docs/standby-exit.md", "docs/front-relay.md"):
            self.assertTrue("файл закрытого ключа" in (ROOT / name).read_text(encoding="utf-8"), name)

    def test_guide_says_what_else_may_be_asked_during_the_login_by_key(self) -> None:
        guide = (ROOT / "docs/interactive-deploy.md").read_text(encoding="utf-8")
        combined = guide[guide.index("## Несколько функций одним запуском"):]
        # Общий запуск: после вопросов о функциях вход по ключу может спросить ещё.
        step = combined[combined.index("3. Если в запуске назван новый резервный или третий EXIT"):]
        step = step[:step.index("\n4. ")]
        for phrase in ("пароль `sudo` пользователя", "которого назвал сервер", "файл ключа заново"):
            self.assertIn(phrase, step)
        rows = [line for line in guide.splitlines() if "текущий и новый SSH-порт, пароль" in line]
        # Резервный и третий EXIT в мастере и строка общего запуска.
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertIn("пароль SSH либо, после Enter, файл закрытого ключа", row)
        # ENTRY на этой машине от обычного пользователя: мастер говорит об этом сразу.
        self.assertIn("останавливается сразу после ответа «да» на первый вопрос", guide)

    @unittest.skipUnless(LINUX and GREP, "нужен grep")
    def test_changed_files_pass_the_secret_scan_of_the_repository(self) -> None:
        # Шаг CI «Поиск потенциальных секретов» (scripts/check-secrets.sh) останавливается
        # на любой строке, похожей на ключ. Набор unittest этот сценарий не запускает,
        # поэтому его выражение применяется здесь к файлам первого входа по ключу.
        scanner = (ROOT / "scripts" / "check-secrets.sh").read_text(encoding="utf-8")
        pattern = re.search(r"grep -Ein -- \\\n\s+'([^'\n]+)' \\\n", scanner).group(1)
        for name in ("tests/test_first_login_key.py", "scripts/lib/interactive_deploy.py", "install.sh",
                     "README.md", "README.en.md", "docs/install.md", "docs/install.en.md",
                     "docs/interactive-deploy.md", "docs/standby-exit.md", "docs/front-relay.md",
                     "docs/security-boundary.md"):
            found = subprocess.run(
                [GREP, "-Ein", "--", pattern, str(ROOT / name)], capture_output=True, text=True, timeout=60,
                check=False,
            )
            self.assertEqual(found.stdout, "", name)
            self.assertEqual(found.returncode, 1, name)


if __name__ == "__main__":
    unittest.main()
