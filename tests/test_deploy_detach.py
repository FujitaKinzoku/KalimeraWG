"""Deploy, который переживает обрыв SSH, и kalimera-deploy --attach.

Повод: на рабочем ENTRY роль sing_box перезапустила sing-box, через который шёл
SSH владельца, связь оборвалась, и deploy умер посреди последнего прогона.

Главные проверки идут настоящими процессами: установщик (main() из
scripts/lib/interactive_deploy.py с временным inventory) запускается в
псевдотерминале, а вместо ansible-playbook стоит программа, которая пишет строки,
ждёт и записывает, какие сигналы и от кого получила. Обрыв SSH - это закрытие
ведущей стороны псевдотерминала: ядро шлёт SIGHUP, запись в терминал даёт EIO,
как в жизни. Чего тест не воспроизводит: sudo с use_pty между терминалом и
установщиком (sudo пересылает SIGHUP сам, а после ухода его монитора терминал
установщика исчезает) - это та же пара SIGHUP и EIO.
"""

from __future__ import annotations

import contextlib
import fcntl
import importlib.util
import io
import json
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import textwrap
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).parents[1]
LIB = ROOT / "scripts" / "lib"
sys.path.insert(0, str(LIB))

import deploy_detach  # noqa: E402
import deploy_progress  # noqa: E402

BASH = shutil.which("bash")


def atexit_unregister(function) -> None:
    import atexit

    atexit.unregister(function)


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DEPLOY = load("interactive_deploy_detach", LIB / "interactive_deploy.py")

# Вместо ansible-playbook: пишет строки, ждёт FAKE_SECONDS и записывает в
# FAKE_DIR/events.jsonl свой сеанс, свои дескрипторы и каждый сигнал с PID
# отправителя. SIGINT и SIGTERM завершают его, как настоящий ansible-playbook.
FAKE_ANSIBLE = textwrap.dedent(
    """\
    import json, os, signal, sys, time

    fake = os.environ["FAKE_DIR"]
    signals = [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]
    signal.pthread_sigmask(signal.SIG_BLOCK, signals)

    def note(event, **data):
        with open(os.path.join(fake, "events.jsonl"), "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"event": event, "pid": os.getpid(), **data}) + "\\n")

    note("start", sid=os.getsid(0), pgid=os.getpgid(0), stdin_tty=os.isatty(0),
         stdout_tty=os.isatty(1), ignore_int=os.environ.get("FAKE_IGNORE_INT") == "1")
    deadline = time.monotonic() + float(os.environ.get("FAKE_SECONDS", "3"))
    step = 0
    while time.monotonic() < deadline:
        info = signal.sigtimedwait(signals, 0.1)
        if info is not None:
            note("signal", signo=info.si_signo, sender=info.si_pid)
            if info.si_signo == signal.SIGINT and os.environ.get("FAKE_IGNORE_INT") == "1":
                continue
            if info.si_signo in (signal.SIGINT, signal.SIGTERM):
                print("fake ansible: interrupted", flush=True)
                sys.exit(130)
        step += 1
        print(f"TASK [fake : step {step}] ok", flush=True)
    note("finish")
    print("PLAY RECAP fake-host ok=1 changed=0 failed=0", flush=True)
    """
)

# Установщик целиком: main() с аргументами из HARNESS_ARGS. Режимы подменяют
# только то, что к проверке не относится или что задаёт место проверки.
HARNESS = textwrap.dedent(
    """\
    import json, os, signal, sys
    # Как в сеансе SSH: SIGHUP по умолчанию, даже если запустивший тесты процесс
    # его игнорирует (игнорирование наследуется через exec).
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    sys.path.insert(0, os.environ["HARNESS_LIB"])
    import interactive_deploy as deploy

    mode = os.environ.get("HARNESS_MODE", "")
    if mode == "questions":
        # Шаги перед вопросом, которым нужен полный inventory.
        for name in ("migrate_production_inventory", "repair_standby_exit_inventory", "drop_stale_xray_override"):
            setattr(deploy, name, lambda *args, **kwargs: None)
    if mode == "protected-prompt":
        # Вопрос внутри изменения серверов, как подтверждение нового SSH-порта
        # между установкой и настройкой серверов.
        real_ansible = deploy.ansible

        def ansible(*args, **kwargs):
            real_ansible(*args, **kwargs)
            deploy.require_operator_ssh_confirmation()

        deploy.ansible = ansible
    if "block-hup" in mode:
        # Обрыв виден только как EIO при записи: SIGHUP до установщика не доходит.
        import signal
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP})
    if "quiet" in mode:
        # После шага - тихий шаг, как завершающая очистка (run_quiet_step).
        real_quiet = deploy.ansible

        def quiet(*args, **kwargs):
            real_quiet(*args, **kwargs)
            deploy.run_quiet_step(["ansible-playbook"], "завершение: проба")

        deploy.ansible = quiet
    if "slow-tick" in mode:
        # Запись файла состояния на границе шага растянута: Ctrl+C попадает в неё.
        import time
        real_tick = deploy.SESSION.tick
        state = {"done": False}

        def tick(view=None, force=False):
            if force and view is not None and not state["done"]:
                state["done"] = True
                open(os.path.join(os.environ["FAKE_DIR"], "tick-sleep"), "w").close()
                time.sleep(2)
            return real_tick(view, force)

        deploy.SESSION.tick = tick
    if "slow-exit" in mode:
        # Долгий обработчик atexit, зарегистрированный внутри main(), как
        # аварийная очистка: он идёт после main() и до записи итога.
        import atexit, time
        real_finish = deploy.finish_deploy_progress

        def finish(*args, **kwargs):
            def slow():
                open(os.path.join(os.environ["FAKE_DIR"], "atexit-sleep"), "w").close()
                time.sleep(3)

            atexit.register(slow)
            return real_finish(*args, **kwargs)

        deploy.finish_deploy_progress = finish
    if "hup-after-close" in mode:
        # Обрыв SSH после записи итога, пока интерпретатор завершается: обработчик
        # зарегистрирован до main(), поэтому atexit выполняет его после SESSION.close.
        import atexit, time

        def hup_after_close():
            os.kill(os.getpid(), signal.SIGHUP)
            time.sleep(0.3)

        atexit.register(hup_after_close)
    if "hup-in-close" in mode:
        # Обрыв SSH посреди записи итога (SESSION.close).
        real_write_once = deploy.SESSION._write_once
        hup_sent = {"done": False}

        def write_once(path):
            if deploy.SESSION.status.get("finished_at") and not hup_sent["done"]:
                hup_sent["done"] = True
                os.kill(os.getpid(), signal.SIGHUP)
            return real_write_once(path)

        deploy.SESSION._write_once = write_once
    if mode == "weekly":
        # Еженедельное окно без серверов: решение - «перезагрузить», а перезагрузка
        # и сводка только записываются в FAKE_DIR/weekly.jsonl.
        def weekly_note(name, value):
            with open(os.path.join(os.environ["FAKE_DIR"], "weekly.jsonl"), "a", encoding="utf-8") as handle:
                handle.write(json.dumps({name: value}, ensure_ascii=False) + "\\n")

        deploy.telegram_notify = lambda text: weekly_note("digest", text)
        deploy.read_confirmed_cascade_rows = lambda: (0, [("ENTRY", "OK", "служба dnsmasq", "", "", "")])
        deploy.decide_auto_reboot = lambda *args, **kwargs: deploy.AutoRebootDecision("reboot", "", ("entry",))
        deploy.auto_reboot_settings = lambda production: None
        deploy.write_auto_state = lambda *args, **kwargs: None
        deploy.execute_auto_reboot = lambda *args, **kwargs: weekly_note("reboot", list(args[3]))
        deploy.WEEKLY_LOCK_WAIT_SECONDS = float(os.environ.get("HARNESS_LOCK_WAIT", "10"))
    if os.environ.get("HARNESS_TERMINAL_SECONDS"):
        deploy.deploy_detach.TERMINAL_WRITE_SECONDS = float(os.environ["HARNESS_TERMINAL_SECONDS"])
    sys.argv = ["interactive_deploy.py", "--repo-root", os.environ["HARNESS_REPO"], *json.loads(os.environ["HARNESS_ARGS"])]
    deploy.main()
    """
)

ROWS, COLUMNS = 40, 120


def read_events(directory: Path) -> list[dict]:
    path = directory / "events.jsonl"
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


@unittest.skipIf(os.name == "nt", "нужны POSIX-сигналы и псевдотерминал")
class InstallerProcessCase(unittest.TestCase):
    """Временный каталог: репозиторий с inventory, HOME, каталог журналов и подмена ansible-playbook."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.production = self.repo / "inventory" / "production"
        (self.production / "group_vars" / "all").mkdir(parents=True)
        (self.production / "hosts.yml").write_text(
            yaml.safe_dump({"all": {"children": {"entry": {"hosts": {"entry-managed": {"ansible_host": "192.0.2.10"}}}}}}),
            encoding="utf-8",
        )
        (self.production / "group_vars" / "all" / "vault.yml").write_text("$ANSIBLE_VAULT;1.1;AES256\n", encoding="utf-8")
        (self.production / "group_vars" / "all" / "main.yml").write_text("{}\n", encoding="utf-8")
        (self.production / "group_vars" / "front.yml").write_text("{}\n", encoding="utf-8")
        self.home = self.root / "home"
        password = self.home / ".config" / "awg-iac" / "production-vault.pass"
        password.parent.mkdir(parents=True)
        # Пароль Vault собран из частей: в репозитории нет ничего похожего на секрет.
        password.write_text("-".join(("test", "vault", "pass")) + "\n", encoding="utf-8")
        self.run_dir = self.root / "run"
        self.fake_dir = self.root / "fake"
        self.fake_dir.mkdir()
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "ansible-playbook"
        fake.write_text(f"#!{sys.executable}\n" + FAKE_ANSIBLE, encoding="utf-8")
        fake.chmod(0o755)
        self.harness = self.root / "harness.py"
        self.harness.write_text(HARNESS, encoding="utf-8")
        self.env = {
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(self.home),
            "TERM": "xterm",
            "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONIOENCODING": "utf-8",
            deploy_progress.ENV_LOG_DIR: str(self.run_dir),
            "SSH_CONNECTION": "192.0.2.1 50000 192.0.2.10 22",
            "HARNESS_LIB": str(LIB),
            "HARNESS_REPO": str(self.repo),
            "HARNESS_ARGS": json.dumps(["--terminal-only"]),
            "FAKE_DIR": str(self.fake_dir),
            "FAKE_SECONDS": "3",
        }
        self.addCleanup(self.kill_leftovers)

    def kill_leftovers(self) -> None:
        for event in read_events(self.fake_dir):
            with contextlib.suppress(OSError):
                os.kill(int(event["pid"]), signal.SIGKILL)

    # Процессы.

    def spawn_in_terminal(self, **extra: str) -> tuple[int, int]:
        env = {**self.env, **extra}
        pid, master = pty.fork()
        if pid == 0:  # pragma: no cover - дочерний процесс
            try:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLUMNS, 0, 0))
                os.execve(sys.executable, [sys.executable, str(self.harness)], env)
            finally:
                os._exit(127)
        self.addCleanup(self.reap, pid)
        return pid, master

    def reap(self, pid: int) -> None:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)

    @staticmethod
    def drain(master: int | None, seconds: float, until=None) -> bytes:
        """Читать терминал seconds секунд или пока until() не станет истиной."""
        data = b""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if until is not None and until():
                break
            if master is None:
                time.sleep(0.05)
                continue
            ready, _, _ = select.select([master], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
        return data

    def wait_for(self, condition, master: int | None = None, seconds: float = 30.0) -> bytes:
        output = self.drain(master, seconds, condition)
        self.assertTrue(condition(), "условие не наступило; вывод терминала:\n" + output.decode("utf-8", "replace")[-3000:])
        return output

    def fake_started(self) -> bool:
        return any(event["event"] == "start" for event in read_events(self.fake_dir))

    def wait_exit(self, pid: int, master: int | None = None, seconds: float = 60.0) -> tuple[int, bytes]:
        output = b""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                output += self.drain(master, 0.2)
                return status, output
            output += self.drain(master, 0.1)
        self.fail("установщик не завершился; вывод терминала:\n" + output.decode("utf-8", "replace")[-3000:])
        raise AssertionError  # pragma: no cover

    def status(self) -> dict:
        document = deploy_detach.read_status(self.run_dir)
        self.assertIsNotNone(document, "нет файла состояния deploy")
        return document

    def log_text(self) -> str:
        path = self.status().get("log")
        self.assertTrue(path, "в файле состояния нет журнала")
        return Path(path).read_text(encoding="utf-8")


class SshDropTests(InstallerProcessCase):
    def test_hint_then_attended_run_finishes_with_report_in_status(self) -> None:
        pid, master = self.spawn_in_terminal(FAKE_SECONDS="1")
        status, output = self.wait_exit(pid, master)
        os.close(master)
        text = output.decode("utf-8", "replace")
        self.assertTrue(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, text[-2000:])
        self.assertIn(deploy_detach.HINT, text)
        self.assertIn("Терминальный интерфейс всех активных серверов обновлён", text)
        document = self.status()
        self.assertEqual((document["state"], document["exit_code"]), ("finished", 0))
        self.assertEqual(document["command"], "kalimera-deploy --terminal-only")
        self.assertIn("Терминальный интерфейс всех активных серверов обновлён", "\n".join(document["report"]["lines"]))
        self.assertEqual(document["report"]["title"], "deploy завершён")
        self.assertIsNone(document["detached_at"])
        start = next(event for event in read_events(self.fake_dir) if event["event"] == "start")
        # ansible-playbook в своём сеансе, без терминала.
        self.assertNotEqual(start["sid"], pid)
        self.assertEqual(start["sid"], start["pid"])
        self.assertFalse(start["stdin_tty"])
        self.assertFalse(start["stdout_tty"])

    def test_closed_terminal_detaches_and_the_deploy_finishes(self) -> None:
        # Как обрыв SSH: ведущая сторона псевдотерминала закрыта посреди шага.
        pid, master = self.spawn_in_terminal(FAKE_SECONDS="3")
        before = self.wait_for(self.fake_started, master).decode("utf-8", "replace")
        self.assertIn(deploy_detach.HINT, before)
        os.close(master)
        status, _ = self.wait_exit(pid)
        self.assertTrue(os.WIFEXITED(status), status)
        self.assertEqual(os.WEXITSTATUS(status), 0, self.log_text()[-2000:])
        document = self.status()
        self.assertEqual((document["state"], document["exit_code"]), ("finished", 0))
        self.assertIsNotNone(document["detached_at"])
        log = self.log_text()
        self.assertIn(f"{deploy_detach.MARK}Связь с терминалом потеряна", log)
        # Шаг дошёл до конца: ansible-playbook обрыва не заметил.
        self.assertIn("PLAY RECAP fake-host", log)
        events = read_events(self.fake_dir)
        self.assertEqual([event["event"] for event in events], ["start", "finish"])
        # Итог после обрыва - в журнале и в файле состояния, без управляющих символов.
        self.assertIn(f"{deploy_detach.MARK}Терминальный интерфейс всех активных серверов обновлён", log)
        self.assertNotIn("\x1b[", log)
        self.assertIn("Терминальный интерфейс всех активных серверов обновлён", "\n".join(document["report"]["lines"]))

    def test_after_sighup_nothing_is_written_to_the_terminal(self) -> None:
        pid, master = self.spawn_in_terminal(FAKE_SECONDS="3")
        self.wait_for(self.fake_started, master)
        os.kill(pid, signal.SIGHUP)
        self.wait_for(lambda: self.status().get("state") == "detached", master)
        # То, что успело уйти в терминал до обработки сигнала.
        self.drain(master, 0.5)
        status, after = self.wait_exit(pid, master)
        os.close(master)
        self.assertEqual(after, b"")
        self.assertTrue(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, self.log_text()[-2000:])
        self.assertEqual(self.status()["state"], "finished")
        self.assertIn("PLAY RECAP fake-host", self.log_text())
        self.assertEqual([event["event"] for event in read_events(self.fake_dir)], ["start", "finish"])

    def test_prompt_after_the_drop_takes_the_safe_answer(self) -> None:
        # Вопрос «вход по новому SSH-порту проверен» внутри изменения серверов: обрыв,
        # пока он ждёт ответа, даёт «нет» и безопасную остановку, а не зависание.
        pid, master = self.spawn_in_terminal(HARNESS_MODE="protected-prompt", FAKE_SECONDS="0.5")
        output = b""

        def asked() -> bool:
            return "Вход kalimera по административному ключу".encode("utf-8") in output

        deadline = time.monotonic() + 30
        while not asked() and time.monotonic() < deadline:
            output += self.drain(master, 0.2)
        self.assertTrue(asked(), output.decode("utf-8", "replace")[-2000:])
        os.kill(pid, signal.SIGHUP)
        status, _ = self.wait_exit(pid, master, seconds=30)
        os.close(master)
        self.assertTrue(os.WIFEXITED(status), status)
        self.assertEqual(os.WEXITSTATUS(status), 1)
        document = self.status()
        self.assertEqual((document["state"], document["exit_code"]), ("failed", 1))
        self.assertIn("Установка безопасно остановлена", document["message"])
        log = self.log_text()
        self.assertIn("остался без ответа", log)
        self.assertIn("принят ответ «нет»", log)


class InterruptTests(InstallerProcessCase):
    def test_ctrl_c_is_forwarded_to_the_ansible_process_group(self) -> None:
        pid, master = self.spawn_in_terminal(FAKE_SECONDS="20")
        self.wait_for(self.fake_started, master)
        os.write(master, b"\x03")  # Ctrl+C в терминале запуска
        status, _ = self.wait_exit(pid, master, seconds=40)
        os.close(master)
        self.assertTrue(
            (os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGINT)
            or (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 130),
            status,
        )
        signals = [event for event in read_events(self.fake_dir) if event["event"] == "signal"]
        # SIGINT пришёл один раз и от установщика: терминал до ansible-playbook не достаёт.
        self.assertEqual([(event["signo"], event["sender"]) for event in signals], [(signal.SIGINT, pid)])
        document = self.status()
        self.assertEqual((document["state"], document["exit_code"]), ("interrupted", 130))

    def test_sigterm_to_the_installer_interrupts_like_ctrl_c(self) -> None:
        log = (self.root / "out.txt").open("wb")
        self.addCleanup(log.close)
        process = subprocess.Popen(
            [sys.executable, str(self.harness)], env={**self.env, "FAKE_SECONDS": "20"},
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        )
        self.addCleanup(self.reap, process.pid)
        self.wait_for(self.fake_started)
        process.send_signal(signal.SIGTERM)
        process.wait(timeout=40)
        signals = [event for event in read_events(self.fake_dir) if event["event"] == "signal"]
        self.assertEqual([(event["signo"], event["sender"]) for event in signals], [(signal.SIGINT, process.pid)])
        self.assertEqual(self.status()["state"], "interrupted")

    def test_child_that_ignores_ctrl_c_gets_sigterm(self) -> None:
        session = deploy_detach.DeploySession()
        process = session.start(
            [sys.executable, "-c", FAKE_ANSIBLE], env={**self.env, "FAKE_SECONDS": "30", "FAKE_IGNORE_INT": "1"},
            stdout=subprocess.DEVNULL,
        )
        self.addCleanup(self.reap, process.pid)
        self.wait_for(self.fake_started)
        with mock.patch.object(deploy_detach, "INTERRUPT_GRACE_SECONDS", 0.5):
            started = time.monotonic()
            session.stop_child(process)
        self.assertIsNotNone(process.poll())
        self.assertLess(time.monotonic() - started, 10)
        signals = [event["signo"] for event in read_events(self.fake_dir) if event["event"] == "signal"]
        self.assertEqual(signals, [signal.SIGINT, signal.SIGTERM])


class QuestionPhaseTests(InstallerProcessCase):
    def test_sighup_while_questions_are_asked_stops_the_installer_as_before(self) -> None:
        # Вопрос до записи inventory: обрыв останавливает установщик, ничего не меняя.
        pid, master = self.spawn_in_terminal(
            HARNESS_MODE="questions", HARNESS_ARGS=json.dumps(["--resume", "--rotate-front-disguise"])
        )
        output = b""
        deadline = time.monotonic() + 30
        while "Продолжить".encode("utf-8") not in output and time.monotonic() < deadline:
            output += self.drain(master, 0.2)
        self.assertIn("Продолжить".encode("utf-8"), output, output.decode("utf-8", "replace")[-2000:])
        document = self.status()
        self.assertEqual((document["state"], document["phase"]), ("running", "questions"))
        os.kill(pid, signal.SIGHUP)
        status, _ = self.wait_exit(pid, master, seconds=30)
        os.close(master)
        self.assertTrue(os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGHUP, status)
        self.assertFalse(self.fake_started())
        # Итог записать было некому: читатели видят прерванный запуск.
        self.assertEqual(deploy_detach.effective_state(self.status()), "stale")
        stream = io.StringIO()
        self.assertEqual(deploy_detach.attach(self.run_dir, stream=stream), 1)
        self.assertIn("прерван", stream.getvalue())


class ConcurrencyTests(InstallerProcessCase):
    def test_second_deploy_is_refused_and_attach_follows_the_first(self) -> None:
        out = (self.root / "first.txt").open("wb")
        self.addCleanup(out.close)
        first = subprocess.Popen(
            [sys.executable, str(self.harness)], env={**self.env, "FAKE_SECONDS": "4"},
            stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
        )
        self.addCleanup(self.reap, first.pid)
        self.wait_for(self.fake_started)
        second = subprocess.run(
            [sys.executable, str(self.harness)], env={**self.env, "FAKE_SECONDS": "0.1"},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(second.returncode, 1, second.stdout + second.stderr)
        self.assertIn("kalimera-deploy уже выполняется на этом сервере", second.stderr)
        self.assertIn(f"PID {first.pid}", second.stderr)
        self.assertIn("kalimera-deploy --attach", second.stderr)
        # Отказ ничего не записал за первый deploy и не запустил свой.
        self.assertEqual(self.status()["pid"], first.pid)
        self.assertEqual(len([event for event in read_events(self.fake_dir) if event["event"] == "start"]), 1)
        # --attach из другого сеанса: следит до конца и выходит с кодом deploy.
        attached = subprocess.run(
            [sys.executable, "-I", str(LIB / "deploy_detach.py"), "--attach"],
            env={**self.env, "TERM": "dumb"}, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(first.wait(timeout=60), 0)
        self.assertEqual(attached.returncode, 0, attached.stdout + attached.stderr)
        self.assertIn("deploy --attach", attached.stdout)
        self.assertIn("Ctrl+C - перестать следить; deploy продолжится", attached.stdout)
        self.assertIn("Код возврата: 0", attached.stdout)
        self.assertIn("Терминальный интерфейс всех активных серверов обновлён", attached.stdout)


class TransactionalInterruptTests(unittest.TestCase):
    """Ctrl+C посреди обновления компонентов возвращает inventory, как раньше."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.repo = root / "repo"
        production = self.repo / "inventory" / "production"
        (production / "group_vars" / "all").mkdir(parents=True)
        self.files = {
            production / "hosts.yml": yaml.safe_dump({"all": {"children": {
                "entry": {"hosts": {"entry-managed": {"ansible_connection": "local"}}},
                "exit": {"hosts": {"exit-managed": {"ansible_host": "192.0.2.20"}}},
            }}}),
            production / "group_vars" / "all" / "vault.yml": "$ANSIBLE_VAULT;1.1;AES256\n",
            production / "group_vars" / "all" / "main.yml": yaml.safe_dump({
                "security_admin_authorized_keys": ["ssh-ed25519 AAAA admin"],
                "security_require_admin_authorized_key": True,
                "awg_package_versions": {"amneziawg": "1.0.0"},
            }),
            production / "group_vars" / "entry.yml": "entry_version: old\n",
            production / "group_vars" / "exit.yml": "exit_version: old\n",
        }
        for path, text in self.files.items():
            path.write_text(text, encoding="utf-8")
        self.home = root / "home"
        password = self.home / ".config" / "awg-iac" / "production-vault.pass"
        password.parent.mkdir(parents=True)
        password.write_text("-".join(("test", "vault", "pass")) + "\n", encoding="utf-8")
        self.run_dir = root / "run"

    def test_ctrl_c_during_the_update_restores_the_inventory(self) -> None:
        production = self.repo / "inventory" / "production"

        def prepare(_production: Path) -> None:
            # Новая версия записана в inventory перед прогоном.
            for name in ("all/main.yml", "entry.yml", "exit.yml"):
                (production / "group_vars" / name).write_text("new: version\n", encoding="utf-8")

        session = deploy_detach.DeploySession()
        self.addCleanup(lambda: session.lock_fd is not None and os.close(session.lock_fd))
        quiet = {
            name: mock.DEFAULT
            for name in (
                "migrate_production_inventory", "repair_standby_exit_inventory", "drop_stale_xray_override",
                "require_amneziawg_ppa", "ensure_mobile_awg3_vault_material", "adopt_inventory_clients",
                "show_front_deploy_state", "ensure_runtime_secret_material", "ensure_admin_account_material",
                "update_saved_client_configs_cps", "update_saved_client_configs_signature",
                "pin_resolved_awg_packages", "recover_saved_admin_access", "verify_saved_inventory_access",
                "refresh_saved_automation_sources", "start_deploy_progress", "cleanup_deployment",
            )
        }
        out = io.StringIO()
        saved = signal.getsignal(signal.SIGHUP), signal.getsignal(signal.SIGTERM)
        with mock.patch.multiple(DEPLOY, **quiet), \
                mock.patch.object(DEPLOY, "SESSION", session), \
                mock.patch.object(DEPLOY, "atexit"), \
                mock.patch.object(DEPLOY, "complete_ssh_transition", return_value=False), \
                mock.patch.object(DEPLOY, "prepare_amneziawg_update", side_effect=prepare), \
                mock.patch.object(DEPLOY, "ansible", side_effect=KeyboardInterrupt) as ansible, \
                mock.patch.dict(os.environ, {"HOME": str(self.home), deploy_progress.ENV_LOG_DIR: str(self.run_dir)}), \
                mock.patch.object(sys, "argv", ["deploy", "--repo-root", str(self.repo), "--resume", "--update-amneziawg"]), \
                contextlib.redirect_stdout(out), self.assertRaises(KeyboardInterrupt):
            DEPLOY.main()
        ansible.assert_called_once()
        for path, text in self.files.items():
            self.assertEqual(path.read_text(encoding="utf-8"), text, path.name)
        self.assertIn("Обновление прервано. Прежние версии возвращены в inventory", out.getvalue())
        self.assertEqual(session.outcome[:2], (130, "interrupted"))
        # Защищённая фаза закончилась вместе с main(): SIGTERM и вывод - прежние.
        self.assertFalse(session.protected)
        self.assertEqual(signal.getsignal(signal.SIGTERM), saved[1])
        self.assertNotIsInstance(sys.stdout, deploy_detach.GuardedStream)
        # SIGHUP до выхода процесса (обработчики atexit) по-прежнему отсоединяет;
        # следующий запуск main() в том же процессе возвращает прежний обработчик.
        self.assertTrue(session.lingering)
        self.assertEqual(signal.getsignal(signal.SIGHUP), session._hangup)  # noqa: SLF001
        session.reset()
        self.assertEqual(signal.getsignal(signal.SIGHUP), saved[0])


class PromptAfterDetachTests(unittest.TestCase):
    """Вопрос, на который после обрыва некому ответить."""

    def detached(self):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(DEPLOY.SESSION, "protected", True))
        stack.enter_context(mock.patch.object(DEPLOY.SESSION, "detached", True))
        stack.enter_context(mock.patch("builtins.input", side_effect=AssertionError("ввод после обрыва")))
        stack.enter_context(mock.patch.object(DEPLOY.getpass, "getpass", side_effect=AssertionError("ввод после обрыва")))
        return stack

    def test_no_by_default_question_answers_no(self) -> None:
        out = io.StringIO()
        with self.detached(), contextlib.redirect_stdout(out):
            self.assertFalse(DEPLOY.prompt_bool("Продолжить", False))
        self.assertIn("Вопрос «Продолжить» остался без ответа", out.getvalue())
        self.assertIn("принят ответ «нет»", out.getvalue())

    def test_yes_by_default_question_stops_instead_of_answering_yes(self) -> None:
        with self.detached(), self.assertRaises(SystemExit) as stopped:
            DEPLOY.prompt_bool("Применить", True)
        self.assertIn("ответ «да» без владельца не принимается", str(stopped.exception.code))

    def test_free_text_and_secret_questions_stop(self) -> None:
        for call in (
            lambda: DEPLOY.prompt("Имя", "phone"),
            lambda: DEPLOY.prompt_secret("Пароль: "),
            DEPLOY.prompt_admin_public_key,
        ):
            with self.subTest(call=call), self.detached(), self.assertRaises(SystemExit) as stopped:
                call()
            self.assertIn("остался без ответа", str(stopped.exception.code))

    def test_ssh_port_confirmation_stops_the_installation_safely(self) -> None:
        with self.detached(), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stopped:
            DEPLOY.require_operator_ssh_confirmation()
        self.assertIn("старые SSH-порты сохранены", str(stopped.exception.code))

    def test_front_commit_is_cancelled(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            production = Path(directory)
            (production / "group_vars").mkdir()
            for name in ("entry.yml", "front.yml"):
                (production / "group_vars" / name).write_text(
                    "front_replacement_state: prepared\nfront_previous_public_ipv4: 192.0.2.30\n", encoding="utf-8"
                )
            with self.detached(), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stopped:
                DEPLOY.commit_front_replacement(production)
            self.assertIn("Commit отменён", str(stopped.exception.code))
            self.assertIn("prepared", (production / "group_vars" / "front.yml").read_text(encoding="utf-8"))

    def test_end_of_input_in_a_live_terminal_is_also_no(self) -> None:
        with mock.patch.object(DEPLOY.SESSION, "protected", True), mock.patch.object(DEPLOY.SESSION, "detached", False), \
                mock.patch("builtins.input", side_effect=EOFError), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(DEPLOY.prompt_bool("Продолжить", False))
        # До изменения серверов конец ввода обрабатывается как раньше.
        with mock.patch.object(DEPLOY.SESSION, "protected", False), mock.patch("builtins.input", side_effect=EOFError), \
                self.assertRaises(EOFError):
            DEPLOY.prompt_bool("Продолжить", False)

    def test_passwords_are_not_shown_after_the_drop(self) -> None:
        out = io.StringIO()
        with self.detached(), contextlib.redirect_stdout(out):
            self.assertFalse(DEPLOY.show_generated_account_passwords({"ENTRY · kalimera": "секрет"}))
        self.assertEqual(out.getvalue(), "")
        self.assertIn("kalimera-deploy --resume", DEPLOY.ACCOUNT_PASSWORDS_HELD)


class GuardedStreamTests(unittest.TestCase):
    """Вывод установщика в защищённой фазе."""

    class Broken(io.StringIO):
        """Терминал, который исчез: запись даёт EIO."""

        def write(self, text: str) -> int:
            raise OSError(5, "Input/output error")

    def test_terminal_write_error_detaches_and_keeps_the_line_for_the_log(self) -> None:
        session = deploy_detach.DeploySession()
        kept: list[str] = []
        target = self.Broken()

        def detach(_reason: str = "") -> None:
            session.detached = True
            # После dup2 поток пишет в журнал.
            stream._stream = mock.Mock(write=kept.append, flush=lambda: None)  # noqa: SLF001

        stream = deploy_detach.GuardedStream(target, session)
        with mock.patch.object(session, "detach", side_effect=detach):
            stream.write("\x1b[32mИтог\x1b[0m\n")
            stream.write("\x1b[2Kкадр экрана\n")
        self.assertTrue(session.detached)
        self.assertEqual(kept, [f"{deploy_detach.MARK}Итог\n", f"{deploy_detach.MARK}кадр экрана\n"])
        self.assertFalse(stream.isatty())

    def test_repaint_frame_that_hit_the_drop_is_not_logged(self) -> None:
        session = deploy_detach.DeploySession()
        kept: list[str] = []

        def detach(_reason: str = "") -> None:
            session.detached = True
            stream._stream = mock.Mock(write=kept.append, flush=lambda: None)  # noqa: SLF001

        stream = deploy_detach.GuardedStream(self.Broken(), session)
        with mock.patch.object(session, "detach", side_effect=detach):
            stream.write("\x1b[3A\r\x1b[2K  шаг 1 из 6\n")
        self.assertEqual(kept, [])

    def test_terminal_only_output_never_reaches_the_log(self) -> None:
        session = deploy_detach.DeploySession()
        target = io.StringIO()
        stream = deploy_detach.GuardedStream(target, session)
        with session.terminal_only():
            stream.write("пароль: виден в терминале\n")
        session.detached = True
        with session.terminal_only():
            stream.write("пароль: после обрыва\n")
        stream.write("обычная строка\n")
        self.assertEqual(
            target.getvalue(), f"пароль: виден в терминале\n{deploy_detach.MARK}обычная строка\n"
        )

    def test_terminal_only_output_goes_past_the_stream_buffer(self) -> None:
        # Через копию дескриптора терминала: строка, которую терминал не принял,
        # не остаётся в буфере sys.stdout, чтобы уйти потом в журнал.
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        with os.fdopen(write_end, "w", encoding="utf-8") as handle:
            session = deploy_detach.DeploySession()
            stream = deploy_detach.GuardedStream(handle, session)
            self.addCleanup(lambda: stream._terminal_fd is not None and os.close(stream._terminal_fd))  # noqa: SLF001
            with session.terminal_only():
                stream.write("секретная строка\n")
            self.assertEqual(os.read(read_end, 1024), "секретная строка\n".encode("utf-8"))


class StatusFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.session = deploy_detach.DeploySession()
        self.addCleanup(lambda: self.session.lock_fd is not None and os.close(self.session.lock_fd))

    def acquire(self, argv: list[str]) -> None:
        self.assertIsNone(self.session.acquire(argv, {deploy_progress.ENV_LOG_DIR: str(self.directory)}))

    def test_command_line_keeps_only_argument_names(self) -> None:
        secret = "".join(("s3", "cr", "et"))
        self.acquire(["--repo-root", "/srv/kalimera", "--resume", f"--recovery-key-file=/root/{secret}", "--enable-soax-auto"])
        text = (self.directory / deploy_detach.STATUS_NAME).read_text(encoding="utf-8")
        document = json.loads(text)
        self.assertEqual(document["command"], "kalimera-deploy --resume --recovery-key-file --enable-soax-auto")
        self.assertNotIn(secret, text)
        self.assertNotIn("/srv/kalimera", text)
        self.assertEqual(document["pid"], os.getpid())
        self.assertEqual((document["state"], document["phase"]), ("running", "questions"))
        self.assertEqual((self.directory / deploy_detach.STATUS_NAME).stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)

    def test_second_session_is_refused_while_the_lock_is_held(self) -> None:
        self.acquire(["--resume"])
        other = deploy_detach.DeploySession()
        refused = other.acquire(["--resume"], {deploy_progress.ENV_LOG_DIR: str(self.directory)})
        self.assertIsNotNone(refused)
        self.assertIn("kalimera-deploy --attach", refused)
        self.assertIn(f"PID {os.getpid()}", refused)
        self.assertIsNone(other.lock_fd)

    def test_interrupted_write_is_repeated_with_the_latest_state(self) -> None:
        self.acquire(["--resume"])
        real = self.session._write_once  # noqa: SLF001
        calls: list[str] = []

        def write_once(path: Path) -> None:
            calls.append(self.session.status["state"])
            if len(calls) == 1:
                # Сигнал посреди записи: обработчик меняет состояние и просит запись.
                self.session.update(force=True, state="detached")
            real(path)

        with mock.patch.object(self.session, "_write_once", side_effect=write_once):
            self.session.update(force=True, stage="шаг 1 из 4: настройка серверов")
        self.assertEqual(calls, ["running", "detached"])
        document = deploy_detach.read_status(self.directory)
        self.assertEqual((document["state"], document["stage"]), ("detached", "шаг 1 из 4: настройка серверов"))

    def test_outcome_and_report_are_written_on_close(self) -> None:
        self.acquire(["--resume"])
        self.session.set_report("deploy завершён: каскад настроен и проверен", "OK", ["Deploy занял 14 мин."])
        self.session.set_outcome(0, "finished")
        self.session.close()
        document = deploy_detach.read_status(self.directory)
        self.assertEqual((document["state"], document["exit_code"]), ("finished", 0))
        self.assertEqual(document["report"]["lines"], ["Deploy занял 14 мин."])
        self.assertIsNotNone(document["finished_at"])

    def test_marker_for_self_heal_is_refreshed_only_if_it_exists(self) -> None:
        self.acquire(["--resume"])
        self.session.protected = True
        marker = self.directory / "kalimera-deploy.active"
        self.session.marker_path = marker
        self.session.refresh_marker()
        self.assertFalse(marker.exists())
        # Отметку поставил site.yml этого deploy: она подновляется.
        marker.touch()
        touched = time.time() - 60
        os.utime(marker, (touched, touched))
        self.session._marker_touched = 0.0  # noqa: SLF001
        self.session.status["started_at"] = touched - 30
        # Часы уходят вперёд на срок подновления, а не на часы: шаг, который стоит
        # на одной задаче дольше MARKER_STALL_SECONDS, отметку не подновляет.
        later = time.monotonic() + deploy_detach.MARKER_REFRESH_SECONDS + 1
        with mock.patch.object(deploy_detach.time, "monotonic", return_value=later):
            self.session.refresh_marker()
        self.assertGreater(marker.stat().st_mtime, touched + 30)
        # Отметка живёт три часа после касания; подновление идёт чаще.
        heal = (ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2").read_text(encoding="utf-8")
        self.assertIn("readonly deploy_marker_ttl=10800", heal)
        self.assertLess(deploy_detach.MARKER_REFRESH_SECONDS, 10800)


class AttachTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.log = self.directory / "deploy-20261207-120000-abcd.log"

    def write(self, **fields: object) -> None:
        document = {
            "version": 1, "pid": os.getpid(), "pid_start": deploy_detach.process_start(os.getpid()),
            "started_at": time.time() - 60, "command": "kalimera-deploy --resume --enable-soax-auto",
            "state": "running", "phase": "servers", "log": str(self.log), "stage": "шаг 1 из 4: настройка серверов",
            "percent": 41, "task": "sing_box · Перезапуск sing-box", "detached_at": None, "finished_at": None,
            "exit_code": None, "message": "", "report": None,
        }
        document.update(fields)
        (self.directory / deploy_detach.STATUS_NAME).write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")

    def attach(self, **kwargs) -> tuple[int, str]:
        stream = io.StringIO()
        code = deploy_detach.attach(self.directory, stream=stream, **kwargs)
        return code, stream.getvalue()

    def test_no_deploy(self) -> None:
        code, text = self.attach()
        self.assertEqual(code, 0)
        self.assertIn("нет запусков", text)

    def test_finished_deploy_shows_its_report(self) -> None:
        self.write(state="finished", exit_code=0, finished_at=time.time(), report={
            "title": "deploy завершён: каскад настроен и проверен", "status": "OK",
            "lines": ["Резервная копия контроллера сохранена: EXIT, FRONT."],
        })
        code, text = self.attach()
        self.assertEqual(code, 0)
        for expected in ("завершён", "deploy завершён: каскад настроен и проверен",
                         "Резервная копия контроллера сохранена: EXIT, FRONT.", "Код возврата: 0",
                         "kalimera-deploy --resume --enable-soax-auto"):
            self.assertIn(expected, text)

    def test_failed_deploy_shows_the_reason_and_its_code(self) -> None:
        self.write(state="failed", exit_code=1, message="Установка безопасно остановлена: старые SSH-порты сохранены")
        code, text = self.attach()
        self.assertEqual(code, 1)
        self.assertIn("Установка безопасно остановлена", text)
        self.assertIn(str(self.log), text)

    def test_process_gone_without_a_report_is_interrupted(self) -> None:
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        self.write(state="detached", pid=dead.pid, pid_start="", detached_at=time.time())
        code, text = self.attach()
        self.assertEqual(code, 1)
        self.assertIn("прерван", text)
        self.assertIn("kalimera-deploy --resume", text)
        # Тот же PID у другого процесса: время его запуска другое.
        self.write(state="running", pid_start="1")
        self.assertEqual(deploy_detach.effective_state(deploy_detach.read_status(self.directory)), "stale")

    def test_running_deploy_is_followed_to_the_end(self) -> None:
        self.log.write_text(
            "\n=== шаг 1 из 4: настройка серверов ===\nTASK [x] ok\n"
            f"{deploy_detach.MARK}Связь с терминалом потеряна в 12:01:02: deploy продолжается без него.\n",
            encoding="utf-8",
        )
        self.write(state="detached", detached_at=time.time())
        ticks = {"count": 0}

        def sleep(_seconds: float) -> None:
            ticks["count"] += 1
            if ticks["count"] == 1:
                with self.log.open("a", encoding="utf-8") as handle:
                    handle.write("\n=== шаг 2 из 4: проверка каскада ===\nfatal: [exit-managed]: UNREACHABLE!\n")
                    handle.write("незаконченная стр")
                self.write(state="detached", detached_at=time.time(), stage="шаг 2 из 4: проверка каскада", percent=80)
            elif ticks["count"] == 2:
                with self.log.open("a", encoding="utf-8") as handle:
                    handle.write(f"ока\n{deploy_detach.MARK}Терминальный интерфейс обновлён.\n")
                self.write(state="finished", exit_code=0, finished_at=time.time(), report={
                    "title": "deploy завершён", "status": "OK", "lines": ["Терминальный интерфейс обновлён."],
                })

        code, text = self.attach(interval=0, sleep=sleep)
        self.assertEqual(code, 0)
        self.assertIn("ПОСЛЕДНИЕ СТРОКИ ЖУРНАЛА", text)
        self.assertIn("▶ шаг 1 из 4: настройка серверов", text)
        self.assertIn("Связь с терминалом потеряна", text)
        self.assertIn("▶ шаг 2 из 4: проверка каскада", text)
        self.assertIn("шаг 2 из 4: проверка каскада · 80%", text)
        self.assertIn("fatal: [exit-managed]: UNREACHABLE!", text)
        self.assertIn("Код возврата: 0", text)
        self.assertNotIn("TASK [x]", text)
        self.assertNotIn("незаконченная стр\n", text)

    def test_ctrl_c_stops_only_the_watching(self) -> None:
        self.write(state="detached", detached_at=time.time())
        code, text = self.attach(interval=0, sleep=mock.Mock(side_effect=KeyboardInterrupt))
        self.assertEqual(code, 130)
        self.assertIn("Наблюдение остановлено; deploy продолжается", text)
        self.assertEqual(deploy_detach.read_status(self.directory)["state"], "detached")

    def test_command_line_accepts_only_attach(self) -> None:
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(deploy_detach.main(["--attach", "--resume"]), 2)
        result = subprocess.run(
            [sys.executable, "-I", str(LIB / "deploy_detach.py"), "--attach"],
            env={"PATH": os.environ.get("PATH", ""), "TERM": "dumb", deploy_progress.ENV_LOG_DIR: str(self.directory)},
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("нет запусков", result.stdout)
        # Только чтение: каталог, которого нет, не создаётся.
        missing = self.directory / "missing"
        deploy_detach.state_directory(create=False, environment={deploy_progress.ENV_LOG_DIR: str(missing)})
        self.assertFalse(missing.exists())


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class CommandEntryTests(unittest.TestCase):
    """Шлюз администратора, функция оболочки, ./deploy и справочник команд."""

    def setUp(self) -> None:
        from test_audit_hardening import GATEWAY, render

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        repo = self.root / "repo"
        repo.mkdir()
        deploy = repo / "deploy"
        deploy.write_text('#!/usr/bin/env bash\nprintf "deploy %s\\n" "$*"\n', encoding="utf-8")
        deploy.chmod(0o755)
        text = render(
            GATEWAY,
            awg_node_role="entry",
            security_controller_repo_path=str(repo),
            security_admin_command_tier="open",
            security_admin_password_command_path="/usr/local/libexec/kalimera-admin-password",
        ).replace("[[ $EUID -eq 0 ]]", "true")
        self.gateway = self.root / "gateway"
        self.gateway.write_text(text, encoding="utf-8")

    def run_gateway(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([BASH, str(self.gateway), "kalimera-deploy", *arguments], capture_output=True, text=True, timeout=30)

    def test_gateway_lets_attach_through_without_a_password(self) -> None:
        result = self.run_gateway("--attach")
        self.assertEqual((result.returncode, result.stdout), (0, "deploy --attach\n"), result.stderr)

    def test_gateway_still_refuses_unknown_arguments(self) -> None:
        for arguments in (("--attach", "--resume"), ("--attach", "extra"), ("--detach",), ("--resume", "--attach")):
            with self.subTest(arguments=arguments):
                result = self.run_gateway(*arguments)
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertIn("Разрешено:", result.stderr)
                self.assertIn("--attach", result.stderr)

    def test_shell_function_and_help_name_the_command(self) -> None:
        tools = (ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'--attach') _kalimera_admin kalimera-deploy --attach ;;", tools)
        status = (ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2").read_text(encoding="utf-8")
        self.assertIn('("kalimera-deploy --attach", ', status)
        for document in ("README.md", "README.en.md", "docs/interactive-deploy.md"):
            self.assertIn("kalimera-deploy --attach", (ROOT / document).read_text(encoding="utf-8"), document)

    def test_deploy_script_attaches_without_the_controller_environment(self) -> None:
        # Ни venv, ни pip, ни пароля Vault: --attach запускается раньше всего этого.
        data = self.root / "data"
        data.mkdir()
        result = subprocess.run(
            [BASH, str(ROOT / "deploy"), "--attach"],
            env={"PATH": os.environ.get("PATH", ""), "HOME": str(self.root), "XDG_DATA_HOME": str(data),
                 "TERM": "dumb", deploy_progress.ENV_LOG_DIR: str(self.root / "run")},
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("нет запусков", result.stdout)
        self.assertEqual(list(data.iterdir()), [])


class ProtectedPhaseWiringTests(unittest.TestCase):
    """Каждый путь, который меняет серверы, входит в защищённую фазу до первого ansible-playbook."""

    def test_every_server_phase_starts_protected(self) -> None:
        source = (LIB / "interactive_deploy.py").read_text(encoding="utf-8")
        main = source[source.index("def run_installer() -> None:"):]
        starts = [index for index in range(len(main)) if main.startswith("start_deploy_progress(", index)]
        self.assertEqual(len(starts), 3)  # --terminal-only, --resume (все его режимы), чистая установка
        for start in starts:
            following = main[start:start + 1200]
            self.assertIn("begin_protected_phase(production)", following)
            self.assertLess(following.index("begin_protected_phase("), following.find("ansible(") if "ansible(" in following else len(following))

    def test_long_programs_of_the_server_phase_run_supervised(self) -> None:
        source = (LIB / "interactive_deploy.py").read_text(encoding="utf-8")
        for function in ("def run(", "def seal_local_controller_state(", "def ssh_connection_works(",
                         "def ansible_adhoc(", "def controller_recovery_key(", "def cleanup_deployment("):
            body = source[source.index(function):]
            body = body[:body.index("\ndef ", 1)]
            with self.subTest(function=function):
                self.assertNotIn("subprocess.run(", body)
                self.assertIn("SESSION.", body)
        quiet = source[source.index("def run_quiet_step("):source.index("class FinalReport:")]
        self.assertIn("SESSION.start(argv, env=env, stdout=log)", quiet)
        progress = (LIB / "deploy_progress.py").read_text(encoding="utf-8")
        self.assertIn("process = supervisor.start(argv, env=env, stdout=log)", progress)
        self.assertIn("start_new_session=True", (LIB / "deploy_detach.py").read_text(encoding="utf-8"))

    def test_session_run_passes_output_and_honours_check(self) -> None:
        session = deploy_detach.DeploySession()
        session.protected = True
        target = io.StringIO()
        with mock.patch.object(sys, "stdout", target):
            result = session.run([sys.executable, "-c", "import os; print('строка'); print(os.getsid(0) == os.getpid())"])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(target.getvalue(), "строка\nTrue\n")
        captured = session.run([sys.executable, "-c", "print('a\\r\\nb')"], capture_output=True, text=True)
        self.assertEqual(captured.stdout, "a\nb\n")
        with self.assertRaises(subprocess.CalledProcessError):
            session.run([sys.executable, "-c", "raise SystemExit(3)"], check=True, stdout=subprocess.DEVNULL)


class ReviewFindingTests(InstallerProcessCase):
    """Находки проверки: окна сигналов, обрыв, видимый только как EIO, и зависший SSH."""

    def alive_fakes(self) -> list[int]:
        alive = []
        for event in read_events(self.fake_dir):
            if event["event"] != "start":
                continue
            try:
                state = Path(f"/proc/{event['pid']}/stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()[0]
            except OSError:
                continue
            if state != "Z":
                alive.append(event["pid"])
        return alive

    def test_ctrl_c_while_the_stage_start_is_recorded_still_stops_the_child(self) -> None:
        # Запись файла состояния на границе шага шла до try: Ctrl+C в ней оставлял
        # ansible-playbook работать в своём сеансе без установщика.
        pid, master = self.spawn_in_terminal(HARNESS_MODE="slow-tick", FAKE_SECONDS="8")
        self.wait_for(lambda: (self.fake_dir / "tick-sleep").exists() and self.fake_started(), master)
        os.write(master, b"\x03")
        status, _ = self.wait_exit(pid, master, seconds=40)
        os.close(master)
        self.assertEqual(self.alive_fakes(), [])
        signals = [(event["signo"], event["sender"]) for event in read_events(self.fake_dir) if event["event"] == "signal"]
        self.assertEqual(signals, [(signal.SIGINT, pid)])
        self.assertNotIn("finish", [event["event"] for event in read_events(self.fake_dir)])
        self.assertEqual(self.status()["state"], "interrupted")

    def test_sighup_after_main_returned_does_not_kill_the_installer(self) -> None:
        # После main() идут обработчики atexit (аварийная очистка, итог). Обрыв в
        # это время убивал процесс, и файл состояния оставался «идёт».
        pid, master = self.spawn_in_terminal(HARNESS_MODE="slow-exit", FAKE_SECONDS="0.5")
        self.wait_for(lambda: (self.fake_dir / "atexit-sleep").exists(), master, seconds=60)
        os.kill(pid, signal.SIGHUP)
        status, _ = self.wait_exit(pid, master, seconds=30)
        os.close(master)
        self.assertTrue(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status)
        document = self.status()
        self.assertEqual((document["state"], document["exit_code"]), ("finished", 0))
        self.assertEqual(deploy_detach.effective_state(document), "finished")

    def test_drop_seen_only_as_eio_leaves_no_terminal_frames_in_the_log(self) -> None:
        # SIGHUP не дошёл, обрыв виден как EIO посреди тихого шага: неотправленный
        # кадр экрана оставался в буфере sys.stdout и уходил потом в журнал.
        pid, master = self.spawn_in_terminal(HARNESS_MODE="quiet block-hup", FAKE_SECONDS="3")
        self.wait_for(lambda: len([e for e in read_events(self.fake_dir) if e["event"] == "start"]) >= 2, master, seconds=60)
        os.close(master)
        status, _ = self.wait_exit(pid, seconds=60)
        self.assertTrue(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, self.log_text()[-2000:])
        document = self.status()
        self.assertEqual((document["state"], document["exit_code"]), ("finished", 0))
        log = self.log_text()
        self.assertIn(f"{deploy_detach.MARK}Связь с терминалом потеряна", log)
        self.assertNotIn("\x1b", log)

    def test_stalled_terminal_detaches_after_the_write_deadline(self) -> None:
        # SSH завис, а не оборвался: терминал открыт, но вывод не принимает (здесь -
        # Ctrl+S, остановка вывода). Раньше установщик ждал в write() до таймаута TCP.
        pid, master = self.spawn_in_terminal(FAKE_SECONDS="3", HARNESS_TERMINAL_SECONDS="1.5")
        self.wait_for(self.fake_started, master)
        os.write(master, b"\x13")
        started = time.monotonic()
        status, _ = self.wait_exit(pid, None, seconds=40)
        self.assertLess(time.monotonic() - started, 30)
        os.close(master)
        self.assertTrue(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, self.log_text()[-2000:])
        document = self.status()
        self.assertEqual((document["state"], document["exit_code"]), ("finished", 0))
        self.assertIsNotNone(document["detached_at"])
        log = self.log_text()
        self.assertIn("потеряна в ", log)
        self.assertIn(" (терминал не принимал вывод 1.5 с): deploy продолжается", log)
        self.assertIn("PLAY RECAP fake-host", log)

    def test_sighup_while_or_after_the_result_is_written_keeps_the_result(self) -> None:
        # Обработчик SIGHUP остаётся до выхода процесса. Обрыв посреди записи итога
        # или после неё превращал завершённый deploy в «идёт без терминала», а у
        # исчезнувшего процесса - в «прерван … --resume».
        for mode in ("hup-in-close", "hup-after-close"):
            with self.subTest(mode=mode):
                pid, master = self.spawn_in_terminal(HARNESS_MODE=mode, FAKE_SECONDS="0.5")
                status, _ = self.wait_exit(pid, master, seconds=60)
                os.close(master)
                self.assertTrue(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status)
                document = self.status()
                self.assertEqual((document["state"], document["exit_code"]), ("finished", 0))
                self.assertIsNotNone(document["finished_at"])
                self.assertEqual(deploy_detach.effective_state(document), "finished")

    def test_terminal_that_resumes_after_a_stall_is_told_and_the_question_names_the_stall(self) -> None:
        # Вывод остановлен Ctrl+S дольше срока, пока идёт шаг перед вопросом: deploy
        # отсоединяется, вопрос получает «нет» с настоящей причиной (не «связь
        # оборвалась»), а терминал после Ctrl+Q получает строку о том, что случилось.
        pid, master = self.spawn_in_terminal(HARNESS_MODE="protected-prompt", FAKE_SECONDS="6", HARNESS_TERMINAL_SECONDS="1.5")
        self.wait_for(self.fake_started, master)
        os.write(master, b"\x13")

        def detached() -> bool:
            document = deploy_detach.read_status(self.run_dir) or {}
            return bool(document.get("detached_at"))

        self.wait_for(detached, None, seconds=30)
        os.write(master, b"\x11")
        status, output = self.wait_exit(pid, master, seconds=60)
        os.close(master)
        self.assertTrue(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 1, status)
        self.assertIn(
            f"{deploy_detach.MARK}Deploy продолжился без терминала: терминал не принимал вывод 1.5 с",
            output.decode("utf-8", "replace"),
        )
        document = self.status()
        self.assertEqual(document["state"], "failed")
        self.assertIn("Установка безопасно остановлена", document["message"])
        log = self.log_text()
        self.assertIn("остался без ответа: терминал не принимал вывод 1.5 с - завис SSH или вывод остановлен", log)
        self.assertNotIn("оборвалась", log)
        self.assertIn("принят ответ «нет»", log)

    def test_stderr_of_steps_stays_on_stderr_without_a_terminal(self) -> None:
        # Без терминала шаг идёт через SESSION.run: stderr ansible-playbook не
        # должен смешиваться с stdout.
        fake = self.root / "bin" / "ansible-playbook"
        fake.write_text(
            f"#!{sys.executable}\n" + FAKE_ANSIBLE.replace(
                'note("finish")', 'note("finish")\nprint("[WARNING]: fake warning on stderr", file=sys.stderr, flush=True)'
            ),
            encoding="utf-8",
        )
        env = {**self.env, "FAKE_SECONDS": "0.3"}
        env.pop("SSH_CONNECTION")
        result = subprocess.run(
            [sys.executable, str(self.harness)], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("[WARNING]: fake warning on stderr", result.stderr)
        self.assertNotIn("[WARNING]", result.stdout)
        self.assertIn("PLAY RECAP fake-host", result.stdout)
        # Без SSH подсказки о --attach нет.
        self.assertNotIn(deploy_detach.HINT, result.stdout)


class LockedModesTests(InstallerProcessCase):
    """Перезагрузка каскада и резервная копия контроллера не идут вместе с deploy."""

    def hold_lock(self) -> None:
        session = deploy_detach.DeploySession()
        self.assertIsNone(session.acquire(["--resume"], {deploy_progress.ENV_LOG_DIR: str(self.run_dir)}))
        self.addCleanup(os.close, session.lock_fd)

    def run_harness(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(self.harness)], env={**self.env, "HARNESS_ARGS": json.dumps(list(arguments))},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )

    def test_cascade_reboot_is_refused_while_a_deploy_runs(self) -> None:
        self.hold_lock()
        result = self.run_harness("--cascade-reboot", "--yes", "--force")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("kalimera-deploy уже выполняется на этом сервере", result.stderr)
        self.assertIn("kalimera-deploy --attach", result.stderr)
        # Файл состояния идущего deploy не переписан.
        self.assertEqual(self.status()["pid"], os.getpid())

    def test_controller_backup_is_skipped_while_a_deploy_runs(self) -> None:
        self.hold_lock()
        result = self.run_harness("--controller-backup")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Резервная копия контроллера не сохранена: kalimera-deploy уже выполняется", result.stdout)
        self.assertFalse(self.fake_started())

    def test_deploy_refused_by_a_lock_without_status_names_the_other_runs(self) -> None:
        # Блокировку держит перезагрузка каскада (без файла состояния): прежний
        # итог deploy не выдаётся за идущий deploy.
        session = deploy_detach.DeploySession()
        self.assertIsNone(session.acquire(["--cascade-reboot"], {deploy_progress.ENV_LOG_DIR: str(self.run_dir)}, record=False))
        self.addCleanup(os.close, session.lock_fd)
        self.assertFalse((self.run_dir / deploy_detach.STATUS_NAME).exists())
        result = self.run_harness("--terminal-only")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("перезагрузка каскада, еженедельное окно или резервная копия контроллера", result.stderr)

    def hold_backup(self, seconds: float | None = None) -> None:
        """Блокировку держит резервная копия контроллера; seconds - сколько."""
        session = deploy_detach.DeploySession()
        self.assertIsNone(session.acquire(
            ["--controller-backup"], {deploy_progress.ENV_LOG_DIR: str(self.run_dir)}, record=False, holder="controller-backup",
        ))
        if seconds is None:
            self.addCleanup(os.close, session.lock_fd)
            return
        release = threading.Timer(seconds, os.close, [session.lock_fd])
        release.start()
        self.addCleanup(release.join)

    def weekly_notes(self) -> list[dict]:
        path = self.fake_dir / "weekly.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.is_file() else []

    def test_refusal_names_the_run_that_holds_the_lock(self) -> None:
        self.hold_backup()
        result = self.run_harness("--terminal-only")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("kalimera-deploy уже выполняется на этом сервере: идёт резервная копия контроллера", result.stderr)

    def test_weekly_window_waits_for_a_short_controller_backup(self) -> None:
        # Таймер резервной копии (06:40 со случайной задержкой) мог держать
        # блокировку в начале окна: перезагрузка откладывалась на неделю, а сводка
        # винила kalimera-deploy, которого нет.
        self.hold_backup(seconds=2)
        env = {**self.env, "HARNESS_MODE": "weekly", "HARNESS_ARGS": json.dumps(["--cascade-weekly"]), "HARNESS_LOCK_WAIT": "30"}
        result = subprocess.run(
            [sys.executable, str(self.harness)], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        notes = self.weekly_notes()
        self.assertIn({"reboot": ["entry"]}, notes)
        digest = [note["digest"] for note in notes if "digest" in note]
        self.assertEqual(len(digest), 1)
        self.assertIn("Перезагрузка: выполняется сейчас: ENTRY", digest[0])

    def test_weekly_window_names_the_run_it_waited_for(self) -> None:
        self.hold_backup()
        env = {**self.env, "HARNESS_MODE": "weekly", "HARNESS_ARGS": json.dumps(["--cascade-weekly"]), "HARNESS_LOCK_WAIT": "1"}
        result = subprocess.run(
            [sys.executable, str(self.harness)], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        notes = self.weekly_notes()
        self.assertNotIn("reboot", [key for note in notes for key in note])
        digest = [note["digest"] for note in notes if "digest" in note]
        self.assertEqual(len(digest), 1)
        self.assertIn("Перезагрузка: требуется, отложена - идёт резервная копия контроллера", digest[0])
        self.assertNotIn("kalimera-deploy", digest[0])


class ReviewUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)

    @unittest.skipIf(os.name == "nt", "нужен SIGALRM")
    def test_terminal_write_that_blocks_past_the_deadline_detaches(self) -> None:
        # Канал, который никто не читает, - как терминал зависшего SSH.
        read_end, write_end = os.pipe()
        os.set_blocking(write_end, False)
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(write_end, b"x" * 65536)
        os.set_blocking(write_end, True)
        handle = os.fdopen(write_end, "w", encoding="utf-8")
        try:
            session = deploy_detach.DeploySession()
            stream = deploy_detach.GuardedStream(handle, session, keep_terminal=False)
            kept: list[str] = []
            reasons: list[str] = []

            def detach(reason: str = "") -> None:
                reasons.append(reason)
                session.detached = True
                stream._stream = mock.Mock(write=kept.append, flush=lambda: None)  # noqa: SLF001

            saved = signal.signal(signal.SIGALRM, session._stalled)  # noqa: SLF001
            self.addCleanup(signal.signal, signal.SIGALRM, saved)
            session.protected = True
            session.saved_handlers[signal.SIGALRM] = saved
            started = time.monotonic()
            with mock.patch.object(deploy_detach, "TERMINAL_WRITE_SECONDS", 0.3), \
                    mock.patch.object(session, "detach", side_effect=detach):
                stream.write("строка, которую терминал не принимает\n" * 8)
            self.assertLess(time.monotonic() - started, 10)
            self.assertEqual(reasons, ["терминал не принимал вывод 0.3 с"])
            self.assertTrue(kept and kept[0].startswith(deploy_detach.MARK))
            self.assertFalse(session._deadline_armed)  # noqa: SLF001
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        finally:
            # Читающий конец закрыт: недописанный буфер не держит закрытие.
            os.close(read_end)
            with contextlib.suppress(OSError):
                handle.close()

    @unittest.skipIf(os.name == "nt", "нужен SIGHUP")
    def test_reset_restores_only_a_real_sighup_handler(self) -> None:
        # Тест, подменивший signal.signal во время main(), не должен оставить
        # подделку обработчиком SIGHUP всего процесса: подделка, похожая на число,
        # становится SIG_IGN, а игнорирование наследуют запущенные установщики.
        saved = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, saved)
        session = deploy_detach.DeploySession()
        signal.signal(signal.SIGHUP, session._hangup)  # noqa: SLF001
        session.lingering = True
        session._exit_hangup = mock.MagicMock()  # noqa: SLF001
        session.reset()
        self.assertEqual(signal.getsignal(signal.SIGHUP), session._hangup)  # noqa: SLF001
        session.lingering = True
        session._exit_hangup = signal.SIG_DFL  # noqa: SLF001
        session.reset()
        self.assertEqual(signal.getsignal(signal.SIGHUP), signal.SIG_DFL)

    def test_sighup_during_a_terminal_write_detaches_after_it(self) -> None:
        session = deploy_detach.DeploySession()
        calls: list[str] = []
        session.protected = True
        with mock.patch.object(session, "detach", side_effect=lambda reason="": calls.append("detach")):
            with session.terminal_write():
                session._hangup(1, None)  # noqa: SLF001
                calls.append("write finished")
            session.settle()
        self.assertEqual(calls, ["write finished", "detach"])

    def test_terminal_copy_is_closed_when_a_detached_phase_ends(self) -> None:
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        handle = os.fdopen(write_end, "w", encoding="utf-8")
        self.addCleanup(handle.close)
        session = deploy_detach.DeploySession()
        guarded = deploy_detach.GuardedStream(handle, session)
        self.assertIsNotNone(guarded._terminal_fd)  # noqa: SLF001
        error = io.StringIO()
        with mock.patch.object(sys, "stdout", guarded), mock.patch.object(sys, "stderr", error):
            session.protected = True
            session.detached = True
            session.saved_streams = (handle, error)
            session.leave_protected()
            self.assertIs(sys.stdout, guarded)
        self.assertIsNone(guarded._terminal_fd)  # noqa: SLF001

    def test_marker_left_by_a_dead_deploy_is_not_refreshed(self) -> None:
        session = deploy_detach.DeploySession()
        marker = self.directory / "kalimera-deploy.active"
        marker.touch()
        old = time.time() - 4 * 3600
        os.utime(marker, (old, old))
        session.marker_path = marker
        session.status = {"started_at": time.time() - 60}
        session.protected = True
        session.refresh_marker()
        self.assertAlmostEqual(marker.stat().st_mtime, old, delta=1)
        # Вне защищённой фазы (вопросы, --summary) отметка не трогается вовсе.
        os.utime(marker, (time.time() - 10, time.time() - 10))
        before = marker.stat().st_mtime
        session.protected = False
        session._marker_touched = 0.0  # noqa: SLF001
        session.refresh_marker()
        self.assertEqual(marker.stat().st_mtime, before)

    def test_marker_path_follows_the_inventory(self) -> None:
        production = self.directory / "production"
        (production / "group_vars" / "all").mkdir(parents=True)
        self.assertEqual(DEPLOY.deploy_marker_path(production), deploy_detach.DEPLOY_MARKER)
        (production / "group_vars" / "all" / "main.yml").write_text(
            "kalimera_deploy_marker_path: /run/other-deploy.active\n", encoding="utf-8"
        )
        self.assertEqual(DEPLOY.deploy_marker_path(production), Path("/run/other-deploy.active"))

    @unittest.skipIf(not hasattr(os, "geteuid"), "нужны владельцы файлов")
    def test_attach_trusts_only_own_private_directories(self) -> None:
        open_dir = self.directory / "open"
        open_dir.mkdir()
        open_dir.chmod(0o755)
        (open_dir / deploy_detach.STATUS_NAME).write_text("{}", encoding="utf-8")
        self.assertIsNone(deploy_detach.state_directory(False, {deploy_progress.ENV_LOG_DIR: str(open_dir)}))
        private = self.directory / "private"
        private.mkdir(mode=0o700)
        self.assertEqual(deploy_detach.state_directory(False, {deploy_progress.ENV_LOG_DIR: str(private)}), private)
        with mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1):
            self.assertIsNone(deploy_detach.state_directory(False, {deploy_progress.ENV_LOG_DIR: str(private)}))
        # Ссылка вместо каталога: ни чтения, ни журналов, ни смены прав по ней.
        link = self.directory / "link"
        link.symlink_to(private)
        self.assertIsNone(deploy_detach.state_directory(False, {deploy_progress.ENV_LOG_DIR: str(link)}))
        self.assertNotEqual(deploy_progress.log_directory({deploy_progress.ENV_LOG_DIR: str(link)}), link)

    def test_attach_strips_terminal_control_from_the_status(self) -> None:
        directory = self.directory / "state"
        directory.mkdir(mode=0o700)
        (directory / deploy_detach.STATUS_NAME).write_text(json.dumps({
            "pid": 1, "state": "finished", "exit_code": 0,
            "command": "kalimera-deploy \x1b]0;TITLE\x07--resume",
            "report": {"title": "итог\x1b[2J", "status": "OK", "lines": ["\x1b[31mстрока\x9b"]},
        }), encoding="utf-8")
        stream = io.StringIO()
        self.assertEqual(deploy_detach.attach(directory, stream=stream), 0)
        text = stream.getvalue()
        self.assertNotIn("\x07", text)
        self.assertNotIn("\x9b", text)
        self.assertNotIn("\x1b]", text)
        self.assertNotIn("\x1b[2J", text)
        self.assertIn("строка", text)

    def test_attach_marks_progress_that_stopped_updating(self) -> None:
        directory = self.directory / "state"
        directory.mkdir(mode=0o700)
        document = {
            "pid": os.getpid(), "pid_start": deploy_detach.process_start(os.getpid()), "state": "running",
            "phase": "servers", "stage": "шаг 1 из 4: настройка серверов", "updated_at": time.time() - 600,
        }
        (directory / deploy_detach.STATUS_NAME).write_text(json.dumps(document), encoding="utf-8")
        stream = io.StringIO()
        with mock.patch.object(deploy_detach, "read_status", side_effect=[document, {**document, "state": "finished", "exit_code": 0}]):
            deploy_detach.attach(directory, stream=stream, interval=0, sleep=lambda _seconds: None)
        self.assertIn("Обновлено", stream.getvalue())
        self.assertIn("10 мин назад", stream.getvalue())

    def test_interrupted_during_questions_suggests_running_the_command_again(self) -> None:
        ui = deploy_progress.KalimeraUi(io.StringIO())
        lines, code = deploy_detach._final_lines(ui, {"pid": 7, "phase": "questions"}, "stale")  # noqa: SLF001
        text = "\n".join(lines)
        self.assertEqual(code, 1)
        self.assertIn("Серверы ещё не менялись: запустите команду заново", text)
        self.assertNotIn("--resume", text)
        self.assertNotIn("перезагрузк", text)
        lines, _code = deploy_detach._final_lines(ui, {"pid": 7, "phase": "servers"}, "stale")  # noqa: SLF001
        self.assertIn("kalimera-deploy --resume", "\n".join(lines))

    @unittest.skipIf(os.name == "nt", "нужен SIGALRM")
    def test_ctrl_c_while_the_write_deadline_starts_leaves_no_timer_or_count(self) -> None:
        # Ctrl+C сразу после запуска таймера: счётчик записей оставался 1 (SIGHUP
        # потом только откладывался), а таймер шёл без флага, и после
        # восстановления SIGALRM по умолчанию процесс убивал «Alarm clock».
        session = deploy_detach.DeploySession()
        saved = signal.signal(signal.SIGALRM, session._stalled)  # noqa: SLF001
        self.addCleanup(signal.signal, signal.SIGALRM, saved)
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)
        session.protected = True
        session.saved_handlers[signal.SIGALRM] = saved
        real = signal.setitimer

        def interrupted(which, seconds, interval=0.0):
            result = real(which, seconds, interval)
            if seconds > 0:
                raise KeyboardInterrupt
            return result

        with mock.patch.object(deploy_detach, "TERMINAL_WRITE_SECONDS", 30.0), \
                mock.patch.object(deploy_detach.signal, "setitimer", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                with session.terminal_write():
                    self.fail("запись не должна начаться")
        self.assertEqual(session._terminal_writes, 0)  # noqa: SLF001
        self.assertFalse(session._timer_running)  # noqa: SLF001
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        calls: list[str] = []
        with mock.patch.object(session, "detach", side_effect=lambda reason="": calls.append("detach")):
            session._hangup(signal.SIGHUP, None)  # noqa: SLF001
        self.assertEqual(calls, ["detach"])

    @unittest.skipIf(os.name == "nt", "нужен SIGHUP")
    def test_close_keeps_the_result_and_then_ignores_sighup(self) -> None:
        directory = self.directory / "state"
        session = deploy_detach.DeploySession()
        self.assertIsNone(session.acquire(["--resume"], {deploy_progress.ENV_LOG_DIR: str(directory)}))
        self.addCleanup(os.close, session.lock_fd)
        self.addCleanup(atexit_unregister, session.close)
        saved = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, saved)
        signal.signal(signal.SIGHUP, session._hangup)  # noqa: SLF001
        session.lingering = True
        session._exit_hangup = signal.SIG_DFL  # noqa: SLF001
        session.set_outcome(0, "finished")
        hangups: list[dict] = []
        real_write_once = session._write_once  # noqa: SLF001

        def write_once(path: Path) -> None:
            # Обрыв посреди записи итога: отсоединение (без перенаправления
            # дескрипторов теста) записывает только время.
            if not hangups:
                hangups.append(dict(session.status))
                with mock.patch.object(deploy_detach.os, "dup2"), mock.patch.object(deploy_detach.os, "write"):
                    session.detach()
            real_write_once(path)

        with mock.patch.object(session, "_write_once", side_effect=write_once):
            session.close()
        self.assertEqual(hangups[0]["state"], "finished")
        document = deploy_detach.read_status(directory)
        self.assertEqual((document["state"], document["exit_code"]), ("finished", 0))
        self.assertIsNotNone(document["detached_at"])
        self.assertEqual(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)
        self.assertFalse(session.lingering)

    def test_question_after_a_stalled_terminal_names_the_stall(self) -> None:
        with mock.patch.object(DEPLOY.SESSION, "detached", True), \
                mock.patch.object(DEPLOY.SESSION, "detach_reason", "терминал не принимал вывод 60 с"):
            text = DEPLOY.unanswered("Продолжить")
        self.assertIn("терминал не принимал вывод 60 с - завис SSH или вывод остановлен клавишами Ctrl+S", text)
        self.assertNotIn("оборвалась", text)

    @unittest.skipIf(os.name == "nt", "нужен flock")
    def test_lock_names_its_holder_and_can_be_waited_for(self) -> None:
        directory = self.directory / "state"
        environment = {deploy_progress.ENV_LOG_DIR: str(directory)}
        holder = deploy_detach.DeploySession()
        self.assertIsNone(holder.acquire(["--controller-backup"], environment, record=False, holder="controller-backup"))
        self.assertEqual(deploy_detach.deploy_running(environment), "резервная копия контроллера")
        other = deploy_detach.DeploySession()
        refused = other.acquire(["--cascade-weekly"], environment, record=False, holder="cascade-weekly")
        self.assertIn("идёт резервная копия контроллера", refused or "")
        self.assertEqual(other.busy_holder, "controller-backup")
        # Ожидание: блокировку освобождают через полсекунды.
        release = threading.Timer(0.5, os.close, [holder.lock_fd])
        release.start()
        self.addCleanup(release.join)
        started = time.monotonic()
        self.assertIsNone(other.acquire(["--cascade-weekly"], environment, record=False, holder="cascade-weekly", wait=10))
        self.addCleanup(os.close, other.lock_fd)
        self.assertLess(time.monotonic() - started, 9)
        self.assertEqual(deploy_detach.deploy_running(environment), "еженедельное окно обслуживания")
        # Без записи о держателе (успел занять, но не записал) - общий текст.
        os.ftruncate(other.lock_fd, 0)
        self.assertEqual(deploy_detach.deploy_running(environment), deploy_detach.UNKNOWN_ACTIVITY)

    def test_end_of_input_is_not_called_a_dropped_connection(self) -> None:
        with mock.patch.object(DEPLOY.SESSION, "protected", True), mock.patch.object(DEPLOY.SESSION, "detached", False):
            self.assertIn("ввод закончился", DEPLOY.unanswered("Продолжить"))
            self.assertNotIn("оборвалась", DEPLOY.unanswered("Продолжить"))
        with mock.patch.object(DEPLOY.SESSION, "detached", True):
            self.assertIn("оборвалась", DEPLOY.unanswered("Продолжить"))

    def test_hint_is_for_ssh_sessions_only(self) -> None:
        proc = self.directory / "proc"

        def process(pid: int, name: str, parent: int) -> None:
            (proc / str(pid)).mkdir(parents=True)
            (proc / str(pid) / "stat").write_text(f"{pid} ({name}) S {parent} 1 1 0 -1\n", encoding="utf-8")

        # Через sudo шлюза: переменных SSH_* нет, sshd - среди предков.
        process(40, "python3", 30)
        process(30, "sudo", 20)
        process(20, "bash", 10)
        process(10, "sshd-session", 1)
        self.assertTrue(deploy_detach.over_ssh({"SUDO_USER": "kalimera"}, proc=proc, pid=40))
        # sudo на локальной консоли: SUDO_USER есть, sshd нет.
        process(41, "python3", 31)
        process(31, "sudo", 21)
        process(21, "login", 1)
        self.assertFalse(deploy_detach.over_ssh({"SUDO_USER": "kalimera"}, proc=proc, pid=41))
        self.assertTrue(deploy_detach.over_ssh({"SSH_CONNECTION": "192.0.2.1 1 192.0.2.2 22"}, proc=proc, pid=41))

    @unittest.skipIf(os.name == "nt", "нужен flock")
    def test_deploy_running_sees_only_a_held_lock(self) -> None:
        directory = self.directory / "state"
        environment = {deploy_progress.ENV_LOG_DIR: str(directory)}
        self.assertFalse(deploy_detach.deploy_running(environment))
        session = deploy_detach.DeploySession()
        self.assertIsNone(session.acquire(["--resume"], environment))
        self.assertTrue(deploy_detach.deploy_running(environment))
        os.close(session.lock_fd)
        self.assertFalse(deploy_detach.deploy_running(environment))
        # Проверка ничего не создаёт.
        missing = self.directory / "missing"
        self.assertFalse(deploy_detach.deploy_running({deploy_progress.ENV_LOG_DIR: str(missing)}))
        self.assertFalse(missing.exists())

    def test_session_run_keeps_stderr_apart_and_colours_ansible(self) -> None:
        session = deploy_detach.DeploySession()
        session.protected = True
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            session.run([sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr)"])
        self.assertEqual((out.getvalue(), err.getvalue()), ("out\n", "err\n"))

        class Terminal(io.StringIO):
            def isatty(self) -> bool:
                return True

        fake = self.directory / "ansible-playbook"
        fake.write_text(
            f"#!{sys.executable}\nimport os\nprint(os.environ.get('ANSIBLE_FORCE_COLOR'), os.environ.get('COLUMNS'))\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        terminal = Terminal()
        size = os.terminal_size((132, 40))
        with mock.patch.object(sys, "stdout", terminal), mock.patch.object(deploy_detach.os, "get_terminal_size", return_value=size), \
                mock.patch.object(terminal, "fileno", return_value=1, create=True):
            session.run([str(fake)], env={"PATH": os.environ.get("PATH", "")})
        self.assertEqual(terminal.getvalue(), "1 132\n")
        # Цвет, заданный владельцем, не трогается; не Ansible - тоже.
        terminal = Terminal()
        with mock.patch.object(sys, "stdout", terminal), mock.patch.object(deploy_detach.os, "get_terminal_size", return_value=size), \
                mock.patch.object(terminal, "fileno", return_value=1, create=True):
            session.run([str(fake)], env={"PATH": os.environ.get("PATH", ""), "ANSIBLE_NOCOLOR": "1"})
        self.assertEqual(terminal.getvalue(), "None 132\n")


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class DeployScriptLockTests(unittest.TestCase):
    """./deploy не обновляет управляющее окружение под идущим deploy."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.calls = self.root / "calls.txt"
        venv = self.root / "data" / "awg-iac" / "controller-venv" / "bin"
        venv.mkdir(parents=True)
        python = venv / "python"
        # Python управляющего окружения: записывает вызов; проверку блокировки
        # выполняет настоящий Python, остальное (pip, установщик) - нет.
        python.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$*" >> "$CALLS"\n'
            f'if [[ "$*" == *deploy_detach.py* ]]; then exec {sys.executable} "$@"; fi\n'
            "exit 0\n",
            encoding="utf-8",
        )
        galaxy = venv / "ansible-galaxy"
        galaxy.write_text('#!/usr/bin/env bash\nprintf "galaxy %s\\n" "$*" >> "$CALLS"\n', encoding="utf-8")
        tools = self.root / "tools"
        tools.mkdir()
        for name in ("python3", "ssh", "ssh-keygen", "ssh-copy-id", "openssl", "sshpass", "ssss-split", "ssss-combine"):
            (tools / name).write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        for path in (python, galaxy, *tools.iterdir()):
            path.chmod(0o755)
        self.state = self.root / "state"
        self.env = {
            "PATH": f"{tools}:/usr/bin:/bin", "HOME": str(self.root), "XDG_DATA_HOME": str(self.root / "data"),
            "CALLS": str(self.calls), "TERM": "dumb", deploy_progress.ENV_LOG_DIR: str(self.state),
        }

    def run_deploy(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run([BASH, str(ROOT / "deploy"), "--summary"], env=self.env, capture_output=True, text=True, timeout=60)

    def test_packages_are_updated_only_when_no_deploy_runs(self) -> None:
        result = self.run_deploy()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("-m pip install", self.calls.read_text(encoding="utf-8"))
        self.assertIn("galaxy collection install", self.calls.read_text(encoding="utf-8"))
        self.calls.unlink()
        session = deploy_detach.DeploySession()
        self.assertIsNone(session.acquire(["--resume"], {deploy_progress.ENV_LOG_DIR: str(self.state)}))
        self.addCleanup(os.close, session.lock_fd)
        result = self.run_deploy()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls.read_text(encoding="utf-8")
        self.assertNotIn("-m pip", calls)
        self.assertNotIn("galaxy", calls)
        self.assertIn("interactive_deploy.py --repo-root", calls)
        self.assertIn("Идёт другой kalimera-deploy: управляющее окружение не обновляется.", result.stderr)

    def test_deploy_names_the_run_that_holds_the_lock(self) -> None:
        session = deploy_detach.DeploySession()
        self.assertIsNone(session.acquire(
            ["--cascade-reboot"], {deploy_progress.ENV_LOG_DIR: str(self.state)}, record=False, holder="cascade-reboot",
        ))
        self.addCleanup(os.close, session.lock_fd)
        result = self.run_deploy()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("-m pip", self.calls.read_text(encoding="utf-8"))
        self.assertIn("Идёт перезагрузка каскада: управляющее окружение не обновляется.", result.stderr)


if __name__ == "__main__":
    unittest.main()
