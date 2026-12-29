"""Deploy, который переживает обрыв SSH, и возврат к нему: kalimera-deploy --attach.

Пока установщик задаёт вопросы, обрыв SSH останавливает его, как раньше: ничего
ещё не изменено. Но когда ответы получены и inventory записан, deploy меняет
серверы, и обрыв посреди этого оставлял каскад настроенным наполовину. Так и
случилось на рабочем ENTRY: роль sing_box перезапустила sing-box, через который
шёл SSH владельца, связь оборвалась, и deploy умер на середине.

С этого места (защищённая фаза) обрыв SSH означает отсоединение, а не
прерывание:

* SIGHUP больше ничего не останавливает. Установщик перенаправляет свои
  stdin, stdout и stderr: stdin - на /dev/null, вывод - в журнал deploy в
  /run/kalimera-deploy. Его строки там помечены «[kalimera-deploy] », чтобы
  отличаться от вывода Ansible. Ошибка записи в терминал (EIO) и терминал,
  который дольше TERMINAL_WRITE_SECONDS не принимает вывод (SSH завис, а не
  оборвался), - тоже обрыв. Защита от SIGHUP действует до выхода процесса,
  включая обработчики atexit;
* ansible-playbook и другие долгие программы запускаются в собственном сеансе
  (setsid): сигналы терминала до них не доходят. Ctrl+C в живом терминале и
  SIGTERM установщику передаются им самим установщиком: SIGINT группе процессов,
  через 15 с - SIGTERM, ещё через 10 с - SIGKILL. Дальше идёт прежний путь
  прерывания (возврат inventory транзакционных обновлений и аварийная очистка);
* вопрос, на который после обрыва некому ответить, получает безопасный ответ
  «нет» либо останавливает deploy с понятной причиной в журнале.

Файл состояния /run/kalimera-deploy/current.json (root, 0600) говорит, какой
deploy идёт, с какой командой (только имена аргументов), на каком шаге, где
журнал и чем он закончился, включая итоговую рамку. Его читает
kalimera-deploy --attach. Блокировка deploy.lock в том же каталоге не даёт
запустить второй deploy, пока идёт первый; её же держат перезагрузка каскада,
еженедельное окно и резервная копия контроллера (без файла состояния), а
./deploy, пока она занята, не обновляет управляющее окружение.

Модуль использует только стандартную библиотеку и deploy_progress: --attach
запускается без пакетов управляющего окружения и без пароля Vault.
"""

from __future__ import annotations

import atexit
import codecs
import contextlib
import errno
import functools
import io
import json
import os
import re
import selectors
import signal
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

try:  # блокировка нужна только на Linux; на других системах её нет
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

# ./deploy запускает модуль сам (python3 -I deploy_detach.py --attach): с -I
# каталог скрипта не входит в путь поиска, поэтому он добавляется явно.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import deploy_progress  # noqa: E402

STATUS_VERSION = 1
STATUS_NAME = "current.json"
LOCK_NAME = "deploy.lock"
# Кто держит блокировку: его имя записано в файле блокировки. Что идёт - для
# сообщений второму запуску, сводки еженедельного окна и ./deploy.
LOCK_HOLDERS = {
    "deploy": "kalimera-deploy",
    "cascade-reboot": "перезагрузка каскада",
    "cascade-weekly": "еженедельное окно обслуживания",
    "controller-backup": "резервная копия контроллера",
    "domains": "изменение списка доменов CDN",
    "spares": "изменение запаса серверов EXIT",
}
# Держатель не записан (успел занять блокировку, но ещё не записал себя).
UNKNOWN_ACTIVITY = "kalimera-deploy, перезагрузка каскада или резервная копия контроллера"
# Строки самого установщика в журнале после обрыва: отличают их от вывода Ansible.
MARK = "[kalimera-deploy] "
HINT = "Если связь оборвётся, deploy продолжится; вернуться к нему: kalimera-deploy --attach"
RUNNING_STATES = ("running", "detached")
# Сколько ждать, пока ansible-playbook сам завершится после Ctrl+C, и после SIGTERM.
INTERRUPT_GRACE_SECONDS = 15.0
TERMINATE_GRACE_SECONDS = 10.0
KILL_GRACE_SECONDS = 5.0
# Как часто файл состояния обновляется во время шага.
STATUS_INTERVAL_SECONDS = 1.0
# Отметка идущего deploy для самовосстановления (playbooks/site.yml). Она живёт три
# часа после последнего касания; пока шаг идёт, установщик подновляет её на ENTRY.
# Путь берётся из inventory (kalimera_deploy_marker_path), если он там переопределён.
DEPLOY_MARKER = Path("/run/kalimera-deploy.active")
MARKER_REFRESH_SECONDS = 300.0
# Отметка подновляется, только пока шаг продвигается. Шаг, который столько времени
# стоит на одной задаче, считается зависшим: отметка больше не подновляется и
# через свои три часа перестаёт действовать. Иначе зависший deploy держал бы её
# бессрочно, и всё это время на ENTRY не работали бы переключатель путей и
# самовосстановление. Самая долгая задача выпуска (ожидание обновления Ubuntu)
# ограничена получасом.
MARKER_STALL_SECONDS = 2700.0
# Отметка, которую тронули раньше начала этого deploy, оставил другой запуск:
# допуск на разницу часов файловой системы.
MARKER_CLOCK_SLACK_SECONDS = 5.0
# Сколько ждать, пока терминал примет вывод. SSH, который завис, а не оборвался
# (туннель перезапущен, пакеты пропадают), держит терминал открытым до таймаута
# TCP - до четверти часа, и запись в него ждёт всё это время. Дольше этого срока
# - тоже обрыв: deploy отсоединяется и идёт дальше.
TERMINAL_WRITE_SECONDS = 60.0
# Ход, который не обновлялся дольше этого, --attach отмечает.
ATTACH_STALE_SECONDS = 60.0
ATTACH_INTERVAL_SECONDS = 0.5
ATTACH_CONTEXT_BYTES = 65536
ATTACH_CONTEXT_LINES = 12
# Как часто --attach печатает строку хода, если шаг не сменился.
ATTACH_PROGRESS_SECONDS = 10.0
PROGRESS_RE = re.compile(r"Выполнено (\d+)%")
FAILURE_RE = re.compile(r"^(fatal|failed): |^ERROR!|^\[ERROR\]")
BOX_CHARACTERS = ("┌", "│", "├", "└")
# Управляющие последовательности терминала (цвет, курсор): в журнал они не пишутся.
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# Кадр экрана хода: перерисовка на месте. После обрыва в журнал он не идёт.
REPAINT = "\x1b[2K"
# Управляющие символы, которые остаются после ANSI_RE (OSC, BEL, C1): --attach
# не передаёт их в терминал.
CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Программы, чей вывод установщик передаёт сам, а цвет у них свой (Ansible).
COLOR_ENVIRONMENT = ("ANSIBLE_NOCOLOR", "ANSIBLE_FORCE_COLOR", "NO_COLOR")
# Сигнал срока записи в терминал (TERMINAL_WRITE_SECONDS).
ALARM = getattr(signal, "SIGALRM", None)


def state_directories(environment: dict[str, str] | None = None) -> list[Path]:
    """Существующие каталоги состояния, которым можно верить: свои и закрытые.

    Запасной каталог в /tmp мог создать кто угодно до первого deploy. Root через
    шлюз команд не должен читать подложенный туда файл состояния и по нему
    открывать чужой «журнал».
    """
    env = os.environ if environment is None else environment
    if env.get(deploy_progress.ENV_LOG_DIR):
        # Каталог назван явно: другие места не просматриваются.
        candidates = [Path(env[deploy_progress.ENV_LOG_DIR])]
    else:
        candidates = deploy_progress.log_directory_candidates(environment)
    return [path for path in candidates if deploy_progress.owned_directory(path, private=True)]


def state_directory(create: bool = True, environment: dict[str, str] | None = None) -> Path | None:
    """Каталог файла состояния и блокировки: тот же, что у журналов deploy.

    create=False ничего не создаёт: так --attach остаётся только чтением. Из
    существующих каталогов берётся первый, где есть файл состояния.
    """
    if create:
        return deploy_progress.log_directory(environment)
    existing = state_directories(environment)
    for path in existing:
        if (path / STATUS_NAME).is_file():
            return path
    return existing[0] if existing else None


def lock_holder(descriptor: int) -> str:
    """Кто держит блокировку, по записи в её файле; "" - не записано или не узнать."""
    try:
        value = os.pread(descriptor, 64, 0).decode("ascii", "replace").strip()
    except (AttributeError, OSError):
        return ""
    return value if value in LOCK_HOLDERS else ""


def holder_activity(holder: str) -> str:
    """Что идёт у держателя блокировки: «резервная копия контроллера» и т. п."""
    return LOCK_HOLDERS.get(holder, UNKNOWN_ACTIVITY)


def deploy_running(environment: dict[str, str] | None = None) -> str:
    """Кто держит блокировку deploy на этом сервере; "" - никто. Ничего не создаёт.

    ./deploy спрашивает это до pip и ansible-galaxy: обновление управляющего
    окружения под работающим ansible-playbook могло бы сломать идущий deploy.
    Ответ - что идёт («резервная копия контроллера»), для сообщения ./deploy.
    """
    if fcntl is None:
        return ""
    for directory in state_directories(environment):
        try:
            descriptor = os.open(directory / LOCK_NAME, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            continue
        try:
            # Общий замок: проба только спрашивает, занят ли замок. С исключительным
            # она сама на мгновение его занимала, и настоящий запуск (резервная
            # копия по таймеру, еженедельное обслуживание), попавший в это
            # мгновение, получал отказ «kalimera-deploy уже выполняется».
            fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError:
            holder = lock_holder(descriptor)
            return "другой kalimera-deploy" if holder == "deploy" else holder_activity(holder)
        finally:
            os.close(descriptor)
    return ""


def clean_text(value: object) -> str:
    """Текст из файла состояния или журнала для терминала: без управляющих символов."""
    return CONTROL_RE.sub("", ANSI_RE.sub("", str(value)))


def process_start(pid: int) -> str:
    """Время запуска процесса по /proc: отличает живой deploy от чужого процесса с тем же PID."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        return text.rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return ""


def process_alive(pid: object, start: object = "") -> bool:
    try:
        number = int(pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False
    if number <= 0:
        return False
    try:
        os.kill(number, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    except OSError:
        return False
    if start:
        current = process_start(number)
        if current and current != str(start):
            return False
    return True


def argument_names(argv: list[str]) -> list[str]:
    """Аргументы запуска без значений: в файл состояния не попадают пути и секреты."""
    names: list[str] = []
    skip = False
    for argument in argv:
        if skip:
            skip = False
            continue
        if not argument.startswith("--"):
            continue
        name = argument.split("=", 1)[0]
        if name == "--repo-root":
            skip = "=" not in argument
            continue
        names.append(name)
    return names


def read_status(directory: Path | None) -> dict | None:
    if directory is None:
        return None
    try:
        document = json.loads((directory / STATUS_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def effective_state(status: dict) -> str:
    """Состояние для читателя: идущий deploy, чей процесс исчез, - «stale» (прерван)."""
    state = str(status.get("state") or "")
    if state in RUNNING_STATES and not process_alive(status.get("pid"), status.get("pid_start", "")):
        return "stale"
    return state


def clock_text(epoch: object, pattern: str = "%H:%M:%S") -> str:
    try:
        return time.strftime(pattern, time.localtime(float(epoch)))  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return ""


def busy_message(status: dict | None, holder: str = "") -> str:
    """Почему второй deploy не запускается, и куда смотреть."""
    if not status or effective_state(status) not in RUNNING_STATES:
        # Блокировку держит запуск без файла состояния: перезагрузка каскада,
        # еженедельное окно или резервная копия контроллера.
        if holder in LOCK_HOLDERS and holder != "deploy":
            return (
                f"kalimera-deploy уже выполняется на этом сервере: идёт {holder_activity(holder)}. "
                "Второй запуск остановлен; повторите команду, когда этот запуск закончится."
            )
        return (
            "kalimera-deploy уже выполняется на этом сервере: идёт перезагрузка каскада, "
            "еженедельное окно или резервная копия контроллера. Второй запуск остановлен; "
            "повторите команду, когда они закончатся."
        )
    details = []
    if status:
        if status.get("pid"):
            details.append(f"PID {clean_text(status['pid'])}")
        started = clock_text(status.get("started_at"), "%Y-%m-%d %H:%M")
        if started:
            details.append(f"запущен {started}")
        if status.get("command"):
            details.append(clean_text(status["command"]))
        if status.get("state") == "detached":
            details.append("связь с терминалом запуска потеряна, deploy идёт сам")
    place = f" ({'; '.join(details)})" if details else ""
    return (
        f"kalimera-deploy уже выполняется на этом сервере{place}. Второй запуск остановлен: "
        "два deploy не должны менять серверы одновременно. Следить за идущим и увидеть "
        "его итог: kalimera-deploy --attach"
    )


def parent_pid(pid: int, proc: Path = Path("/proc")) -> tuple[int, str]:
    """Родитель процесса и имя самого процесса по /proc/PID/stat; (0, "") - не узнать."""
    try:
        text = (proc / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
        name = text[text.index("(") + 1:text.rindex(")")]
        return int(text.rsplit(")", 1)[1].split()[1]), name
    except (OSError, ValueError, IndexError):
        return 0, ""


def over_ssh(environment: dict[str, str] | None = None, *, proc: Path = Path("/proc"),
             pid: int | None = None) -> bool:
    """Запущен ли установщик из сеанса SSH: напрямую или через sudo шлюза команд.

    sudo убирает переменные SSH_*, поэтому через шлюз признак - процесс sshd
    среди предков. SUDO_USER признаком не служит: sudo бывает и на локальной
    или аварийной консоли.
    """
    env = os.environ if environment is None else environment
    if any(env.get(name) for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")):
        return True
    current = os.getpid() if pid is None else pid
    for _depth in range(64):
        parent, name = parent_pid(current, proc)
        if name in ("sshd", "sshd-session"):
            return True
        if parent <= 1:
            return False
        current = parent
    return False


def terminal_gone(error: BaseException) -> bool:
    """Ошибка записи значит, что терминала больше нет (EIO, EPIPE), а не что поток
    закрыт самим процессом (ValueError) или не умеет операцию."""
    return isinstance(error, OSError) and not isinstance(error, ValueError)


class TerminalStalled(OSError):
    """Терминал не принимает вывод дольше TERMINAL_WRITE_SECONDS: SSH завис."""


def stall_reason(error: BaseException) -> str:
    """Причина отсоединения для журнала: только у зависшего терминала."""
    return str(error.strerror or "") if isinstance(error, TerminalStalled) else ""


class GuardedStream(io.TextIOBase):
    """sys.stdout и sys.stderr установщика в защищённой фазе.

    Пока терминал жив, пишет в него как есть. Если запись не удалась (терминал
    уже закрыт, EIO), это тоже обрыв: установщик отсоединяется, а строка уходит
    в журнал. После отсоединения каждая строка получает пометку MARK, а
    управляющие последовательности терминала из неё убираются. Кадр экрана хода,
    на котором обнаружился обрыв, в журнал не пишется. То, что показывается
    только в терминале (session.secret: пароли учётных записей), после обрыва
    отбрасывается.
    """

    def __init__(self, stream, session: "DeploySession", keep_terminal: bool = True) -> None:
        super().__init__()
        self._stream = stream
        self._session = session
        self._line_start = True
        # Копия дескриптора терминала: её не перенаправляет отсоединение. Через
        # неё идёт то, что показывается только в терминале, мимо буфера потока:
        # строка, не дошедшая до терминала, не должна остаться в буфере и уйти
        # потом в журнал.
        self._terminal_fd: int | None = None
        if keep_terminal:
            try:
                self._terminal_fd = os.dup(stream.fileno())
            except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
                self._terminal_fd = None

    def release(self) -> None:
        """Конец защищённой фазы: копия дескриптора терминала больше не нужна."""
        descriptor, self._terminal_fd = self._terminal_fd, None
        if descriptor is not None:
            with contextlib.suppress(OSError):
                os.close(descriptor)

    @property
    def wrapped(self):
        return self._stream

    @property
    def encoding(self):  # type: ignore[override]
        return getattr(self._stream, "encoding", "utf-8")

    @property
    def errors(self):  # type: ignore[override]
        return getattr(self._stream, "errors", "strict")

    def __getattr__(self, name: str):
        return getattr(self._stream, name)

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        if self._session.detached:
            return False
        try:
            return bool(self._stream.isatty())
        except (AttributeError, OSError, ValueError):
            return False

    def fileno(self) -> int:
        return self._stream.fileno()

    def _marked(self, text: str) -> str:
        text = ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
        pieces = []
        for piece in text.splitlines(keepends=True):
            if self._line_start:
                pieces.append(MARK)
            pieces.append(piece)
            self._line_start = piece.endswith("\n")
        return "".join(pieces)

    def _put(self, text: str) -> None:
        if self._session.detached:
            self._stream.write(text)
            self._stream.flush()
            return
        # Запись в живой терминал: со сроком (завис SSH) и под защитой от
        # отсоединения посреди неё (обработчик SIGHUP ждёт её конца).
        with self._session.terminal_write():
            self._stream.write(text)
            if "\n" in text:
                self._stream.flush()

    def _after_failure(self, text: str, marked: bool, error: BaseException) -> None:
        """Запись в терминал не удалась: отсоединиться и сохранить строку в журнале."""
        self._session.detach(stall_reason(error))
        if self._session.secret or REPAINT in text:
            return
        with contextlib.suppress(OSError, ValueError):
            self._put(self._marked(text) if marked else ANSI_RE.sub("", text))

    def _write_secret(self, text: str) -> None:
        """Только в терминал: после обрыва строка пропадает, в журнал она не идёт."""
        if self._session.detached:
            return
        if self._terminal_fd is None:
            with contextlib.suppress(OSError, ValueError):
                self._put(text)
            return
        try:
            with self._session.terminal_write():
                self._stream.flush()
                data = text.encode(self.encoding or "utf-8", "replace")
                while data and not self._session.detached:
                    written = os.write(self._terminal_fd, data)
                    data = data[written:]
        except (OSError, ValueError) as error:
            if terminal_gone(error):
                self._session.detach(stall_reason(error))

    def write(self, text: str) -> int:  # type: ignore[override]
        if not text:
            return 0
        if self._session.secret:
            self._write_secret(text)
            self._session.settle()
            return len(text)
        try:
            self._put(self._marked(text) if self._session.detached else text)
        except (OSError, ValueError) as error:
            if terminal_gone(error) and not self._session.detached:
                self._after_failure(text, True, error)
        self._session.settle()
        return len(text)

    def write_raw(self, text: str) -> None:
        """Вывод дочерней программы: без пометки установщика."""
        if not text:
            return
        try:
            self._put(ANSI_RE.sub("", text) if self._session.detached else text)
        except (OSError, ValueError) as error:
            if terminal_gone(error) and not self._session.detached:
                self._after_failure(text, False, error)
        self._line_start = text.endswith("\n")
        self._session.settle()

    def flush(self) -> None:
        try:
            if self._session.detached:
                self._stream.flush()
            else:
                with self._session.terminal_write():
                    self._stream.flush()
        except (OSError, ValueError) as error:
            if terminal_gone(error) and not self._session.detached:
                self._session.detach(stall_reason(error))
        self._session.settle()

    def close(self) -> None:
        """Поток установщика не закрывается: он обёртка над sys.stdout."""


class Tee(io.TextIOBase):
    """Вывод в поток и копия в память: итог deploy без терминала идёт и в файл состояния."""

    def __init__(self, primary, copy: io.StringIO) -> None:
        super().__init__()
        self.primary = primary
        self.copy = copy

    @property
    def encoding(self):  # type: ignore[override]
        return getattr(self.primary, "encoding", "utf-8")

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:  # type: ignore[override]
        self.copy.write(text)
        self.primary.write(text)
        return len(text)

    def flush(self) -> None:
        self.primary.flush()

    def isatty(self) -> bool:
        try:
            return bool(self.primary.isatty())
        except (AttributeError, OSError, ValueError):
            return False

    def fileno(self) -> int:
        return self.primary.fileno()


def _interrupt(_number: int, _frame: object) -> None:
    raise KeyboardInterrupt


def signal_handler(value: object) -> bool:
    """Настоящий обработчик сигнала: SIG_DFL, SIG_IGN или функция Python."""
    if isinstance(value, signal.Handlers):
        return True
    return isinstance(value, (types.FunctionType, types.MethodType, types.BuiltinFunctionType, functools.partial))


class DeploySession:
    """Один запуск установщика: блокировка, файл состояния и защищённая фаза."""

    def __init__(self) -> None:
        self.directory: Path | None = None
        self.lock_fd: int | None = None
        self.status: dict = {}
        self.protected = False
        self.detached = False
        self.log_path: Path | None = None
        # Где журнал шагов deploy, если его уже завёл экран хода (deploy_progress).
        self.log_source = None
        self.saved_handlers: dict[int, object] = {}
        self.saved_streams: tuple[object, object] | None = None
        self.outcome: tuple[int, str, str] | None = None
        self.report: dict | None = None
        self.marker_path = DEPLOY_MARKER
        self.atexit_registered = False
        # Вывод, который показывается только в терминале (terminal_only).
        self.secret = False
        self._known_log: Path | None = None
        self._written = 0.0
        self._marker_touched = 0.0
        # Обработчик SIGHUP мог прервать запись файла состояния: тогда он только
        # отмечает, что запись нужна, а повторяет её прерванный вызов.
        self._writing = False
        self._write_pending = False
        # Запись в терминал, которая идёт сейчас (GuardedStream). SIGHUP посреди
        # неё отсоединяет deploy после неё: иначе её недописанные байты (кадр
        # экрана с управляющими символами) ушли бы в журнал.
        self._terminal_writes = 0
        self._hangup_pending = False
        self._deadline_armed = False
        self._timer_running = False
        # После main() до выхода процесса (обработчики atexit: аварийная очистка,
        # итог в файле состояния) SIGHUP по-прежнему отсоединяет, а не убивает.
        self.lingering = False
        self._exit_hangup: object = None
        # Итог уже записывается (close): отсоединение после этого не превращает
        # завершённый deploy в «идёт без терминала».
        self._closing = False
        # Почему deploy отсоединился: "" - обрыв (SIGHUP, EIO); иначе терминал,
        # который не принимал вывод.
        self.detach_reason = ""
        # Терминал, который не принимал вывод, мог ожить (Ctrl+Q после Ctrl+S):
        # ему одна строка о том, что deploy идёт без него. Копия дескриптора и
        # недописанная часть строки.
        self._stalled_terminal: int | None = None
        self._stall_note = b""
        # Кто держит блокировку, если её занять не удалось (holder_activity).
        self.busy_holder = ""

    # Блокировка и файл состояния.

    @property
    def status_path(self) -> Path | None:
        return self.directory / STATUS_NAME if self.directory is not None and self.status else None

    def acquire(self, argv: list[str], environment: dict[str, str] | None = None,
                record: bool = True, holder: str = "", wait: float = 0.0) -> str | None:
        """Занять deploy на этом сервере. Возвращает текст отказа, если он уже идёт.

        record=False - только блокировка, без файла состояния: так идут перезагрузка
        каскада, еженедельное окно и резервная копия контроллера. --attach
        по-прежнему показывает последний deploy. holder - кто занял (LOCK_HOLDERS),
        для сообщений другим запускам. wait - сколько секунд ждать, пока
        блокировку освободят.
        """
        if self.lock_fd is not None:
            # Повторный вызов в том же процессе (тесты вызывают main() несколько раз):
            # блокировка уже наша.
            if record:
                self._new_status(argv)
            return None
        directory = state_directory(True, environment)
        if directory is None or fcntl is None:
            return None
        try:
            descriptor = os.open(directory / LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            return None
        deadline = time.monotonic() + max(0.0, wait)
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.busy_holder = lock_holder(descriptor)
                    os.close(descriptor)
                    return busy_message(read_status(directory), self.busy_holder)
                time.sleep(min(1.0, remaining))
        self.busy_holder = ""
        name = holder or ("deploy" if record else "")
        with contextlib.suppress(OSError):
            os.ftruncate(descriptor, 0)
            if name:
                os.pwrite(descriptor, f"{name}\n".encode("ascii"), 0)
        self.lock_fd = descriptor
        self.directory = directory
        if not record:
            return None
        self._new_status(argv)
        if not self.atexit_registered:
            # Регистрируется раньше аварийной очистки deploy: atexit выполняет
            # обработчики в обратном порядке, и итог записывается последним.
            atexit.register(self.close)
            self.atexit_registered = True
        return None

    def _new_status(self, argv: list[str]) -> None:
        now = time.time()
        self.status = {
            "version": STATUS_VERSION,
            "pid": os.getpid(),
            "pid_start": process_start(os.getpid()),
            "started_at": round(now, 3),
            "command": " ".join(["kalimera-deploy", *argument_names(argv)]),
            "state": "running",
            "phase": "questions",
            "log": None,
            "stage": "",
            "percent": None,
            "task": "",
            "detached_at": None,
            "finished_at": None,
            "exit_code": None,
            "message": "",
            "report": None,
            "updated_at": round(now, 3),
        }
        self.write(force=True)

    def write(self, force: bool = False) -> None:
        path = self.status_path
        if path is None:
            return
        if self._writing:
            # Вызов из обработчика сигнала посреди записи: её повторит прерванный вызов.
            self._write_pending = True
            return
        now = time.monotonic()
        if not force and now - self._written < STATUS_INTERVAL_SECONDS:
            return
        self._writing = True
        try:
            while True:
                self._write_pending = False
                self._written = time.monotonic()
                self._write_once(path)
                if not self._write_pending:
                    break
        finally:
            self._writing = False

    def _write_once(self, path: Path) -> None:
        self.status["updated_at"] = round(time.time(), 3)
        log = self.current_log()
        if log is not None:
            self.status["log"] = str(log)
        temporary = path.with_name(f".{STATUS_NAME}.{os.getpid()}.tmp")
        try:
            data = json.dumps(self.status, ensure_ascii=False, indent=1).encode("utf-8")
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                while data:
                    data = data[os.write(descriptor, data):]
            finally:
                os.close(descriptor)
            os.replace(temporary, path)
        except (OSError, RuntimeError, TypeError, ValueError):
            with contextlib.suppress(OSError):
                temporary.unlink()

    def update(self, force: bool = False, **fields: object) -> None:
        self.status.update(fields)
        self.write(force=force)

    def current_log(self) -> Path | None:
        """Журнал deploy. Экран хода может уже закончиться (finish_deploy_progress):
        тогда это последний известный журнал, и отсоединение пишет туда же."""
        if self.log_path is not None:
            return self.log_path
        source = self.log_source
        if source is not None:
            with contextlib.suppress(Exception):
                value = source()
                if value:
                    self._known_log = Path(value)
        return self._known_log

    def set_outcome(self, code: int, state: str, message: str = "") -> None:
        self.outcome = (int(code), state, message)

    def set_outcome_from_exit(self, stopped: SystemExit) -> None:
        code = stopped.code
        if code is None or code == 0:
            self.set_outcome(0, "finished")
        elif isinstance(code, int):
            self.set_outcome(code, "failed")
        else:
            self.set_outcome(1, "failed", str(code))

    def set_report(self, title: str, status: str, lines: list[str]) -> None:
        previous = self.report or {}
        self.report = {
            "title": title or previous.get("title", ""),
            "status": status,
            "lines": [str(line) for line in lines],
        }

    def close(self) -> None:
        """Записать итог: последний обработчик atexit, после аварийной очистки."""
        self._closing = True
        try:
            self._close()
        finally:
            self._announce_stall(final=True)
            if self.lingering:
                # Итог записан, процесс сейчас выйдет: обрыв SSH больше нечего
                # отсоединять, и он не должен трогать файл состояния.
                self.lingering = False
                if hasattr(signal, "SIGHUP") and signal.getsignal(signal.SIGHUP) == self._hangup:
                    with contextlib.suppress(OSError, ValueError, TypeError):
                        signal.signal(signal.SIGHUP, signal.SIG_IGN)

    def _close(self) -> None:
        if self.status_path is None:
            return
        code, state, message = self.outcome or (1, "failed", "установщик завершился, не сообщив итог")
        self.status.update(
            {
                "state": state,
                "exit_code": code,
                "message": message,
                "report": self.report,
                "finished_at": round(time.time(), 3),
            }
        )
        self.write(force=True)

    def reset(self) -> None:
        """Начало main(): прежний запуск в том же процессе (тесты) ничего не оставляет."""
        self.leave_protected()
        if self.lingering:
            self.lingering = False
            # Только если обработчик всё ещё наш, а прежний - настоящий обработчик
            # сигнала: подменённый в тестах signal.signal мог вернуть что угодно.
            if (
                hasattr(signal, "SIGHUP")
                and signal_handler(self._exit_hangup)
                and signal.getsignal(signal.SIGHUP) == self._hangup
            ):
                with contextlib.suppress(OSError, ValueError, TypeError):
                    signal.signal(signal.SIGHUP, self._exit_hangup)  # type: ignore[arg-type]
        self._exit_hangup = None
        self._hangup_pending = False
        self._terminal_writes = 0
        self._closing = False
        self.detach_reason = ""
        self._drop_stalled_terminal()
        self.detached = False
        self.secret = False
        self.outcome = None
        self.report = None
        self.log_path = None
        self.log_source = None
        self._known_log = None

    # Защищённая фаза.

    def enter_protected(self, log_source=None) -> None:
        """С этого места SIGHUP отсоединяет deploy, а не прерывает его."""
        if log_source is not None:
            self.log_source = log_source
        if self.protected:
            return
        self.protected = True
        handlers = [(signal.SIGTERM, _interrupt)]
        # Ctrl+\ - то же прерывание, что Ctrl+C. Шаги идут в своём сеансе и сигнала
        # терминала не получают: без обработчика он убивал только установщик, а
        # ansible-playbook продолжал менять серверы при свободном замке, и
        # следующий kalimera-deploy запускал рядом второй.
        if hasattr(signal, "SIGQUIT"):
            handlers.append((signal.SIGQUIT, _interrupt))
        # Запуск под nohup: SIGHUP уже игнорируется, вывод идёт в файл, и терять
        # нечего. Свой обработчик перенёс бы вывод из файла владельца в журнал
        # в /run на середине deploy.
        if hasattr(signal, "SIGHUP") and signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN:
            handlers.insert(0, (signal.SIGHUP, self._hangup))
        if ALARM is not None and hasattr(signal, "setitimer"):
            handlers.append((ALARM, self._stalled))
        for number, handler in handlers:
            with contextlib.suppress(OSError, ValueError, TypeError):
                self.saved_handlers[number] = signal.signal(number, handler)
        if not isinstance(sys.stdout, GuardedStream):
            self.saved_streams = (sys.stdout, sys.stderr)
            sys.stdout = GuardedStream(sys.stdout, self)
            sys.stderr = GuardedStream(sys.stderr, self, keep_terminal=False)
        self.update(force=True, phase="servers")

    def leave_protected(self, until_exit: bool = False) -> None:
        """Конец защищённой фазы.

        until_exit=True (выход из main()): SIGHUP до самого выхода процесса
        по-прежнему отсоединяет. После main() идут обработчики atexit - аварийная
        очистка и запись итога в файл состояния; обрыв SSH в это время не должен
        убить процесс и оставить «идёт» в файле состояния.
        """
        if not self.protected:
            return
        self.protected = False
        self._disarm_deadline()
        hangup = getattr(signal, "SIGHUP", None)
        for number, handler in self.saved_handlers.items():
            if number == hangup and self.detached:
                continue
            if number == hangup and until_exit and signal_handler(handler):
                self._exit_hangup = handler
                self.lingering = True
                continue
            with contextlib.suppress(OSError, ValueError, TypeError):
                signal.signal(number, handler)  # type: ignore[arg-type]
        self.saved_handlers.clear()
        if self.saved_streams is not None:
            out, err = self.saved_streams
            for name, original in (("stdout", out), ("stderr", err)):
                current = getattr(sys, name)
                if not isinstance(current, GuardedStream):
                    continue
                # Копия дескриптора терминала больше не нужна.
                current.release()
                # После отсоединения вывод остаётся помеченным: дескрипторы уже
                # ведут в журнал.
                if not self.detached:
                    setattr(sys, name, original)
        self.saved_streams = None

    @contextlib.contextmanager
    def terminal_only(self):
        """Вывод только для терминала (пароли учётных записей): после обрыва связи
        он не пишется ни в журнал, ни в файл состояния."""
        previous, self.secret = self.secret, True
        try:
            yield
        finally:
            self.secret = previous

    @contextlib.contextmanager
    def shielded(self):
        """Защитить отдельный шаг (аварийную очистку в atexit) так же, как deploy."""
        entered = not self.protected
        if entered:
            self.enter_protected()
        try:
            yield
        finally:
            if entered:
                self.leave_protected()

    def _hangup(self, _number: int, _frame: object) -> None:
        if self._terminal_writes and not self.detached:
            # Запись в терминал идёт прямо сейчас: отсоединение - сразу после неё
            # (settle), чтобы её недописанные байты не ушли потом в журнал.
            self._hangup_pending = True
            return
        self.detach()

    def settle(self) -> None:
        """Запись в терминал закончилась: выполнить отсоединение, отложенное SIGHUP."""
        if self._hangup_pending and not self._terminal_writes:
            self._hangup_pending = False
            self.detach()

    @contextlib.contextmanager
    def terminal_write(self):
        """Запись в живой терминал: её видит обработчик SIGHUP, и у неё есть срок.

        SSH, который завис, а не оборвался, держит терминал открытым, и запись
        ждёт до таймаута TCP. Через TERMINAL_WRITE_SECONDS она прерывается
        исключением TerminalStalled: для GuardedStream это обрыв, как EIO.
        """
        # Ctrl+C (KeyboardInterrupt) может прийти между любыми двумя шагами: счётчик
        # восстанавливается присваиванием, а таймер останавливает тот, кто застал
        # его остановленным, - даже если сам запуск таймера прервался посередине.
        depth = self._terminal_writes
        owner = not self._timer_running
        try:
            self._terminal_writes = depth + 1
            self._arm_deadline()
            yield
        finally:
            self._terminal_writes = depth
            if owner and self._timer_running:
                self._disarm_deadline()

    def _arm_deadline(self) -> bool:
        if (
            self._timer_running
            or not self.protected
            or ALARM is None
            or ALARM not in self.saved_handlers
            or threading.current_thread() is not threading.main_thread()
        ):
            return False
        # Флаг ставится до запуска таймера: тогда он есть всегда, когда таймер
        # может идти, и leave_protected остановит таймер, даже если запуск прервали.
        self._timer_running = True
        try:
            # Повтор раз в секунду: запись, которая успела передать часть байтов,
            # ждёт снова, и следующий сигнал прервёт уже её.
            signal.setitimer(signal.ITIMER_REAL, TERMINAL_WRITE_SECONDS, 1.0)
        except (AttributeError, OSError, ValueError):
            self._timer_running = False
            return False
        self._deadline_armed = True
        return True

    def _disarm_deadline(self) -> None:
        # Таймер останавливается и после того, как срок уже сработал: он
        # повторяется, а прежний обработчик SIGALRM (по умолчанию) убил бы процесс.
        self._deadline_armed = False
        if not self._timer_running:
            return
        with contextlib.suppress(AttributeError, OSError, ValueError):
            signal.setitimer(signal.ITIMER_REAL, 0)
        # Флаг снимается после остановки: прерванная остановка повторится.
        self._timer_running = False

    def _stalled(self, _number: int, _frame: object) -> None:
        # Сигнал, пришедший после конца записи или повторно, ничего не делает.
        if self._deadline_armed and not self.detached:
            self._deadline_armed = False
            raise TerminalStalled(
                errno.EIO, f"терминал не принимал вывод {TERMINAL_WRITE_SECONDS:g} с"
            )

    def _discard_terminal_output(self) -> None:
        """Сбросить в /dev/null то, что потоки не успели передать умершему терминалу.

        Неудачная запись оставляет байты в буфере sys.stdout; после dup2 они ушли
        бы в журнал - кадр экрана с управляющими символами или второй, без
        пометки, экземпляр строки. Вызывается, пока дескрипторы 1 и 2 ведут в
        /dev/null.
        """
        seen: set[int] = set()
        candidates = [sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__, *(self.saved_streams or ())]
        for stream in candidates:
            while isinstance(stream, (GuardedStream, Tee)):
                stream = stream.wrapped if isinstance(stream, GuardedStream) else stream.primary
            if stream is None or id(stream) in seen:
                continue
            seen.add(id(stream))
            # Повторный вход в запись того же потока из обработчика сигнала даёт
            # RuntimeError: тогда сбрасывать нечего - запись ещё идёт.
            with contextlib.suppress(Exception):
                stream.flush()

    def detach(self, reason: str = "") -> None:
        """Терминала больше нет: deploy продолжается, его вывод идёт в журнал.

        Выполняется и из обработчика сигнала, поэтому пишет только системными
        вызовами: print здесь мог бы войти в уже идущую запись в sys.stdout.
        """
        if self.detached or not (self.protected or self.lingering):
            # Вне защищённой фазы отсоединяться не от чего: вывод не перенаправляется.
            return
        self.detached = True
        self.detach_reason = reason
        self._hangup_pending = False
        if hasattr(signal, "SIGHUP"):
            with contextlib.suppress(OSError, ValueError, TypeError):
                signal.signal(signal.SIGHUP, signal.SIG_IGN)
        if reason and self._stalled_terminal is None:
            # Терминал жив, но не принимал вывод: когда оживёт, ему - одна строка.
            # Установщик остаётся его передним заданием, и Ctrl+C там прервал бы
            # deploy посреди шага, хотя строка зовёт смотреть ход через --attach.
            # Клавиши прерывания с этого терминала больше не действуют; остановить
            # deploy можно сигналом SIGTERM. Курсор, скрытый экраном хода, возвращается.
            for name in ("SIGINT", "SIGQUIT", "SIGTSTP"):
                number = getattr(signal, name, None)
                if number is not None:
                    with contextlib.suppress(OSError, ValueError, TypeError):
                        signal.signal(number, signal.SIG_IGN)
            with contextlib.suppress(OSError):
                self._stalled_terminal = os.dup(1)
                self._stall_note = (
                    f"\033[?25h\r\n{MARK}Deploy продолжился без терминала: {reason} (завис SSH или "
                    "вывод остановлен клавишами Ctrl+S). Этот терминал занят до конца deploy; "
                    "ход и итог - в новом сеансе: kalimera-deploy --attach\r\n"
                ).encode("utf-8")
        log = self.current_log()
        if log is None:
            directory = self.directory or deploy_progress.log_directory()
            log = deploy_progress.new_log_file(directory) if directory is not None else None
        self.log_path = log
        try:
            null = os.open(os.devnull, os.O_RDWR)
            for descriptor in (0, 1, 2):
                os.dup2(null, descriptor)
            self._discard_terminal_output()
            target = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600) if log else null
            os.dup2(target, 1)
            os.dup2(target, 2)
            for descriptor in {null, target}:
                if descriptor > 2:
                    os.close(descriptor)
            cause = f" ({reason})" if reason else ""
            note = (
                f"\n{MARK}Связь с терминалом потеряна в {time.strftime('%H:%M:%S')}{cause}: deploy "
                "продолжается без него. Ход и итог: kalimera-deploy --attach\n"
            )
            os.write(1, note.encode("utf-8"))
        except OSError:
            pass
        fields: dict[str, object] = {"detached_at": round(time.time(), 3)}
        if not self._closing and not self.status.get("finished_at"):
            # Итог уже записан или записывается: состояние остаётся итоговым.
            fields["state"] = "detached"
        self.update(force=True, **fields)

    def _announce_stall(self, final: bool = False) -> None:
        """Строка терминалу, который не принимал вывод, если он ожил. Без ожидания:
        терминал открывается заново (свой O_NONBLOCK, не общий с оболочкой), и
        строка, которая не помещается, ждёт следующего раза. final - последний
        раз, при выходе."""
        if self._stalled_terminal is None:
            return
        try:
            descriptor = os.open(
                f"/proc/self/fd/{self._stalled_terminal}",
                os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY | getattr(os, "O_CLOEXEC", 0),
            )
        except OSError:
            # Терминала больше нет (SSH всё-таки оборвался) или нет /proc.
            self._drop_stalled_terminal()
            return
        try:
            while self._stall_note:
                self._stall_note = self._stall_note[os.write(descriptor, self._stall_note):]
        except BlockingIOError:
            pass
        except OSError:
            self._stall_note = b""
        finally:
            os.close(descriptor)
        if final or not self._stall_note:
            self._drop_stalled_terminal()

    def _drop_stalled_terminal(self) -> None:
        descriptor, self._stalled_terminal = self._stalled_terminal, None
        self._stall_note = b""
        if descriptor is not None:
            with contextlib.suppress(OSError):
                os.close(descriptor)

    # Дочерние программы.

    def tick(self, view=None, force: bool = False) -> None:
        """Шаг идёт: ход в файл состояния, отметка deploy для самовосстановления свежая."""
        # Отсоединение, отложенное SIGHUP посреди записи в терминал, не ждёт следующей записи.
        self.settle()
        if view is not None:
            with contextlib.suppress(AttributeError, IndexError, TypeError):
                self.status.update(
                    {
                        "stage": f"шаг {view.index + 1} из {len(view.titles)}: {view.titles[view.index]}",
                        "percent": view.percent,
                        "task": " · ".join(part for part in (view.role, view.task) if part),
                    }
                )
        self.write(force=force)
        self.refresh_marker()
        self._announce_stall()

    def progressing(self) -> bool:
        """Продвигается ли шаг: шаг или задача сменились не раньше MARKER_STALL_SECONDS назад.

        Процент в счёт не идёт: внутри долгой задачи он растёт по времени.
        """
        key = (self.status.get("stage"), self.status.get("task"))
        now = time.monotonic()
        if key != getattr(self, "_progress_key", None) or not hasattr(self, "_progress_at"):
            self._progress_key, self._progress_at = key, now
        return now - self._progress_at < MARKER_STALL_SECONDS

    def refresh_marker(self) -> None:
        """Подновить отметку deploy на ENTRY, если её поставил этот deploy.

        Создаёт и снимает отметку сам site.yml. Отметку, которую тронули раньше
        начала этого запуска, оставил deploy, умерший на середине: её срок
        истекает сам, и подновлять её нельзя - иначе самовосстановление и
        защита от перезагрузки снова ждали бы три часа после, например,
        kalimera-deploy --terminal-only, который site.yml не запускает.
        """
        if not self.protected:
            return
        # Зависший шаг отметку не подновляет (см. MARKER_STALL_SECONDS).
        if not self.progressing():
            return
        now = time.monotonic()
        if now - self._marker_touched < MARKER_REFRESH_SECONDS:
            return
        self._marker_touched = now
        try:
            started = float(self.status.get("started_at") or 0)
            modified = os.stat(self.marker_path).st_mtime
        except (OSError, TypeError, ValueError):
            return
        if not started or modified < started - MARKER_CLOCK_SLACK_SECONDS:
            return
        with contextlib.suppress(OSError):
            os.utime(self.marker_path)

    def start(self, argv: list[str], *, env: dict[str, str] | None = None, stdout=None,
              stderr=subprocess.STDOUT, cwd: str | None = None) -> subprocess.Popen:
        """Долгая программа шага в собственном сеансе: сигналы терминала до неё не доходят."""
        return subprocess.Popen(
            argv, env=env, cwd=cwd, stdout=stdout, stderr=stderr,
            stdin=subprocess.DEVNULL, start_new_session=True,
        )

    @staticmethod
    def _signal_group(process: subprocess.Popen, number: int) -> None:
        try:
            os.killpg(process.pid, number)
        except ProcessLookupError:
            pass
        except OSError:
            with contextlib.suppress(OSError):
                process.send_signal(number)

    def stop_child(self, process: subprocess.Popen) -> None:
        """Передать прерывание программе шага: SIGINT, затем SIGTERM, затем SIGKILL.

        Повторный Ctrl+C во время ожидания сразу переходит к следующему сигналу.
        """
        steps = [(signal.SIGINT, INTERRUPT_GRACE_SECONDS), (signal.SIGTERM, TERMINATE_GRACE_SECONDS)]
        steps.append((getattr(signal, "SIGKILL", signal.SIGTERM), KILL_GRACE_SECONDS))
        for number, grace in steps:
            if process.poll() is not None:
                return
            self._signal_group(process, number)
            try:
                process.wait(timeout=grace)
                return
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                continue

    def run(self, argv: list[str], **kwargs) -> subprocess.CompletedProcess:
        """subprocess.run для шагов deploy.

        Вне защищённой фазы это сам subprocess.run с теми же аргументами. В ней
        программа идёт в собственном сеансе с stdin из /dev/null, а вывод, который
        раньше шёл прямо в терминал, установщик передаёт сам: умерший терминал не
        роняет программу ошибкой записи. Прерывание передаётся ей через stop_child.
        """
        if not self.protected:
            return subprocess.run(argv, **kwargs)
        options = dict(kwargs)
        check = bool(options.pop("check", False))
        timeout = options.pop("timeout", None)
        data = options.pop("input", None)
        encoding = options.pop("encoding", None)
        errors = options.pop("errors", None) or "strict"
        text_flag = options.pop("text", False)
        newlines_flag = options.pop("universal_newlines", False)
        text = bool(text_flag or newlines_flag or encoding)
        if options.pop("capture_output", False):
            options["stdout"] = options["stderr"] = subprocess.PIPE
        # Потоки, которые раньше шли прямо в терминал, установщик передаёт сам и
        # раздельно: stdout - в sys.stdout, stderr - в sys.stderr.
        echo: list[str] = []
        for name in ("stdout", "stderr"):
            if name not in options:
                options[name] = subprocess.PIPE
                echo.append(name)
        if "stdout" in echo:
            options["env"] = self._color_environment(argv, options.get("env"))
        if data is not None:
            options["stdin"] = subprocess.PIPE
            if isinstance(data, str):
                data = data.encode(encoding or "utf-8", errors)
        else:
            options.setdefault("stdin", subprocess.DEVNULL)
        options["start_new_session"] = True
        process = subprocess.Popen(argv, **options)
        try:
            if not echo:
                out, err = process.communicate(input=data, timeout=timeout)
            else:
                out, err = self._pump(process, echo, data, timeout)
        except subprocess.TimeoutExpired:
            self._signal_group(process, getattr(signal, "SIGKILL", signal.SIGTERM))
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=KILL_GRACE_SECONDS)
            raise
        except BaseException:
            self.stop_child(process)
            raise
        if text:
            # Как subprocess.run в текстовом режиме: перевод строк приводится к LF.
            def decoded(value):
                if not isinstance(value, bytes):
                    return value
                result = value.decode(encoding or "utf-8", errors)
                return result.replace("\r\n", "\n").replace("\r", "\n")

            out, err = decoded(out), decoded(err)
        result = subprocess.CompletedProcess(argv, process.returncode, out, err)
        if check:
            result.check_returncode()
        return result

    def _color_environment(self, argv: list[str], env: dict[str, str] | None) -> dict[str, str] | None:
        """Ansible, чей вывод идёт в живой терминал через установщик, - в цвете.

        Раньше ansible-playbook видел терминал сам и выбирал цвет и ширину по нему;
        теперь его stdout - канал. Цвет, который владелец задал сам, не трогается.
        """
        if not argv or not os.path.basename(str(argv[0])).startswith("ansible"):
            return env
        if self.detached:
            return env
        try:
            if not sys.stdout.isatty():
                return env
            columns = os.get_terminal_size(sys.stdout.fileno()).columns
        except (AttributeError, OSError, ValueError):
            return env
        result = dict(os.environ if env is None else env)
        if not any(name in result for name in COLOR_ENVIRONMENT):
            result["ANSIBLE_FORCE_COLOR"] = "1"
        result.setdefault("COLUMNS", str(columns))
        return result

    def _pump(self, process: subprocess.Popen, echo: list[str], data: bytes | None,
              timeout: float | None) -> tuple[bytes | None, bytes | None]:
        if data is not None and process.stdin is not None:
            with contextlib.suppress(BrokenPipeError):
                process.stdin.write(data)
            process.stdin.close()
        decoders = {name: codecs.getincrementaldecoder("utf-8")("replace") for name in echo}
        collected: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
        deadline = None if timeout is None else time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            for stream, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
                if stream is not None:
                    selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                if deadline is not None and time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(process.args, timeout)
                wait = 0.5 if deadline is None else max(0.0, min(0.5, deadline - time.monotonic()))
                for key, _events in selector.select(wait):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    if key.data in decoders:
                        self._echo(self._echo_target(key.data), decoders[key.data].decode(chunk))
                    else:
                        collected[key.data].append(chunk)
                self.tick()
        for name, decoder in decoders.items():
            self._echo(self._echo_target(name), decoder.decode(b"", final=True))
        remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
        process.wait(timeout=remaining)
        out = None if "stdout" in echo or process.stdout is None else b"".join(collected["stdout"])
        err = None if "stderr" in echo or process.stderr is None else b"".join(collected["stderr"])
        return out, err

    @staticmethod
    def _echo_target(name: str):
        # Каждый раз заново: после отсоединения sys.stdout может смениться.
        return sys.stdout if name == "stdout" else sys.stderr

    def _echo(self, target, text: str) -> None:
        if not text:
            return
        if isinstance(target, GuardedStream):
            target.write_raw(text)
        else:
            with contextlib.suppress(OSError, ValueError):
                target.write(text)
                target.flush()
        found = PROGRESS_RE.findall(text)
        if found:
            self.update(percent=int(found[-1]))


SESSION = DeploySession()


# --- kalimera-deploy --attach ---

STATE_WORDS = {
    "running": ("идёт", "INFO"),
    "detached": ("идёт без терминала запуска", "INFO"),
    "finished": ("завершён", "OK"),
    "failed": ("завершился с ошибкой", "FAIL"),
    "interrupted": ("прерван", "WARN"),
    "stale": ("прерван", "WARN"),
}


def log_line_view(line: str) -> tuple[str, str] | None:
    """Строка журнала, которую стоит показать при наблюдении, и её оттенок."""
    stripped = line.rstrip("\r\n")
    if stripped.startswith(MARK):
        text = stripped[len(MARK):]
        # Итоговую рамку --attach рисует сам по файлу состояния.
        if not text.strip() or text.lstrip().startswith(BOX_CHARACTERS):
            return None
        return text, ""
    if stripped.startswith("=== ") and stripped.endswith(" ==="):
        return "▶ " + stripped[4:-4], "title"
    # Строки «Выполнено N%» плагина не повторяются: ход --attach берёт из файла
    # состояния, там же шаг и задача.
    if FAILURE_RE.search(stripped):
        return stripped[:300], "FAIL"
    return None


class LogFollower:
    """Новые строки журнала; неполная последняя строка ждёт следующего чтения."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self.position = 0
        self.rest = b""

    def context(self, count: int = ATTACH_CONTEXT_LINES) -> list[str]:
        """Последние показываемые строки журнала: что уже было до подключения."""
        if self.path is None:
            return []
        try:
            with open(self.path, "rb") as handle:
                size = handle.seek(0, os.SEEK_END)
                start = max(0, size - ATTACH_CONTEXT_BYTES)
                handle.seek(start)
                data = handle.read(size - start)
        except OSError:
            return []
        if start > 0:
            # Первая строка прочитана не с начала.
            data = data.split(b"\n", 1)[-1] if b"\n" in data else b""
        complete, _newline, rest = data.rpartition(b"\n")
        # Неполная последняя строка будет прочитана целиком при следующем чтении.
        self.position = size - len(rest)
        self.rest = b""
        shown = [line for line in complete.decode("utf-8", "replace").splitlines() if log_line_view(line)]
        return shown[-count:]

    def read(self) -> list[str]:
        if self.path is None:
            return []
        try:
            with open(self.path, "rb") as handle:
                handle.seek(self.position)
                data = handle.read()
        except OSError:
            return []
        self.position += len(data)
        data = self.rest + data
        complete, newline, rest = data.rpartition(b"\n")
        if not newline:
            self.rest = data
            return []
        self.rest = rest
        return complete.decode("utf-8", "replace").splitlines()


def _status_rows(ui: deploy_progress.KalimeraUi, status: dict, state: str) -> list[str]:
    word, tone = STATE_WORDS.get(state, (state or "неизвестно", "INFO"))
    if state == "detached" and status.get("detached_at"):
        word += f" (связь потеряна в {clock_text(status.get('detached_at'))})"
    if state in RUNNING_STATES and status.get("phase") == "questions":
        word = "идут вопросы установщика в терминале запуска"
    command = clean_text(status.get("command") or "kalimera-deploy")
    rows: list[tuple[str, object, str]] = [
        ("Команда", command, ""),
        ("Запущен", f"{clock_text(status.get('started_at'), '%Y-%m-%d %H:%M:%S')} · PID {clean_text(status.get('pid', '?'))}", ""),
        ("Состояние", word, tone if tone in ("WARN", "FAIL") else ""),
    ]
    if status.get("stage"):
        percent = _percent(status)
        rows.append(("Шаг", clean_text(status["stage"]) + (f" · {percent}%" if percent is not None else ""), ""))
    if status.get("task") and state in RUNNING_STATES:
        rows.append(("Задача", clean_text(status["task"]), ""))
    quiet = _quiet_seconds(status)
    if state in RUNNING_STATES and quiet is not None and quiet >= ATTACH_STALE_SECONDS:
        # Ход давно не обновлялся: deploy, возможно, ждёт терминал, который завис.
        rows.append(("Обновлено", f"{clock_text(status.get('updated_at'))} ({_ago(quiet)} назад)", "WARN"))
    if status.get("log"):
        rows.append(("Журнал", clean_text(status["log"]), ""))
    return ui.rows(rows, label_width=9)


def _percent(status: dict) -> int | None:
    try:
        return None if status.get("percent") is None else int(status["percent"])
    except (TypeError, ValueError):
        return None


def _quiet_seconds(status: dict) -> float | None:
    try:
        return max(0.0, time.time() - float(status["updated_at"]))
    except (KeyError, TypeError, ValueError):
        return None


def _ago(seconds: float) -> str:
    return f"{int(seconds)} с" if seconds < 120 else f"{int(seconds // 60)} мин"


def _progress_text(status: dict) -> str:
    parts = [clean_text(status.get("stage") or "")]
    percent = _percent(status)
    if percent is not None:
        parts.append(f"{percent}%")
    if status.get("task"):
        parts.append(f"задача: {clean_text(status['task'])}")
    return " · ".join(part for part in parts if part)


def _repeat_hint(status: dict) -> str:
    """Что делать после прерванного deploy. До изменения серверов --resume может
    быть нечего продолжать (чистая установка без inventory): команда - заново."""
    if status.get("phase") == "questions":
        return "Серверы ещё не менялись: запустите команду заново"
    return "Продолжить: kalimera-deploy --resume"


def _final_lines(ui: deploy_progress.KalimeraUi, status: dict, state: str) -> tuple[list[str], int]:
    code = status.get("exit_code")
    if not isinstance(code, int) or isinstance(code, bool):
        code = None
    log = clean_text(status["log"]) if status.get("log") else ""
    report = status.get("report") if isinstance(status.get("report"), dict) else {}
    raw_lines = report.get("lines")
    report_lines = [clean_text(line) for line in raw_lines] if isinstance(raw_lines, list) else []
    message_lines = [clean_text(line) for line in str(status.get("message") or "").splitlines() if line.strip()]
    if state == "finished":
        lines = list(report_lines)
        lines.append(f"Код возврата: {code if code is not None else 0}")
        box_status = report.get("status") if report.get("status") in ("OK", "WARN") else "OK"
        return ui.box(box_status, clean_text(report.get("title") or "deploy завершён"), lines), int(code or 0)
    if state == "failed":
        lines = message_lines + report_lines
        if log:
            lines.append(f"Журнал: {log}")
        lines.append(f"Код возврата: {code if code is not None else 1}")
        return ui.box("FAIL", "deploy завершился с ошибкой", lines), int(code or 1)
    if state == "interrupted":
        lines = list(message_lines)
        if log:
            lines.append(f"Журнал: {log}")
        lines.append(_repeat_hint(status))
        lines.append(f"Код возврата: {code if code is not None else 130}")
        return ui.box("WARN", "deploy прерван", lines), int(code or 130)
    if status.get("phase") == "questions":
        cause = "его остановили сигналом или обрывом SSH во время вопросов."
    else:
        cause = "его остановили сигналом (например, SIGKILL) или он упал."
    lines = [f"Процесс {clean_text(status.get('pid', '?'))} завершился, не записав итог: {cause}"]
    if log:
        lines.append(f"Журнал: {log}")
    lines.append(_repeat_hint(status))
    return ui.box("WARN", "deploy прерван", lines), 1


def attach(directory: Path | None = None, *, stream=None, interval: float = ATTACH_INTERVAL_SECONDS,
           sleep=time.sleep) -> int:
    """kalimera-deploy --attach: состояние deploy, наблюдение до конца и итог.

    Ctrl+C останавливает только наблюдение: deploy идёт в своём процессе и
    сеансе. Код возврата - код deploy, если он закончился при наблюдении или до
    него; 0 - если deploy не запускался; 130 - наблюдение остановлено.
    """
    stream = stream if stream is not None else sys.stdout
    ui = deploy_progress.KalimeraUi(stream)
    if directory is None:
        directory = state_directory(create=False)
    status = read_status(directory)
    if status is None:
        ui.out(ui.header("deploy --attach", "нет запусков") + [
            "",
            "  Сейчас deploy не выполняется, а сведений о прошлом запуске нет: они хранятся",
            "  в памяти до перезагрузки сервера.",
        ])
        return 0
    state = effective_state(status)
    ui.out(ui.header("deploy --attach", STATE_WORDS.get(state, (clean_text(state), ""))[0]) + _status_rows(ui, status, state))
    stream.flush()
    if state in RUNNING_STATES:
        follower = LogFollower(Path(status["log"]) if status.get("log") else None)
        context = follower.context()
        if context:
            ui.out(ui.section("ПОСЛЕДНИЕ СТРОКИ ЖУРНАЛА"))
            for line in context:
                _print_log_line(ui, line)
        ui.out(ui.section("ХОД", "Ctrl+C - перестать следить; deploy продолжится"))
        shown_progress = _progress_text(status)
        last_shown = 0.0
        try:
            while True:
                fresh = read_status(directory) or status
                if fresh.get("log") and follower.path is None:
                    follower = LogFollower(Path(fresh["log"]))
                for line in follower.read():
                    _print_log_line(ui, line)
                text = _progress_text(fresh)
                now = time.monotonic()
                if text and text != shown_progress and (
                    now - last_shown >= ATTACH_PROGRESS_SECONDS or fresh.get("stage") != status.get("stage")
                ):
                    ui.out(["  " + ui.paint(text, "muted")])
                    shown_progress, last_shown = text, now
                status = fresh
                state = effective_state(status)
                stream.flush()
                if state not in RUNNING_STATES:
                    break
                sleep(interval)
        except KeyboardInterrupt:
            ui.out(["", "  Наблюдение остановлено; deploy продолжается. Вернуться: kalimera-deploy --attach"])
            return 130
        for line in follower.read():
            _print_log_line(ui, line)
    lines, code = _final_lines(ui, status, state)
    ui.out([""] + lines)
    return code


def _print_log_line(ui: deploy_progress.KalimeraUi, line: str) -> None:
    view = log_line_view(line)
    if view is None:
        return
    text, tone = view
    text = clean_text(text)
    ui.out(["  " + (ui.paint(text, tone) if tone else text)])


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--deploy-running"]:
        # Для ./deploy: 0 - блокировка занята, управляющее окружение не обновлять;
        # в stdout - что идёт.
        running = deploy_running()
        if running:
            print(running)
        return 0 if running else 1
    if arguments != ["--attach"]:
        print("Использование: kalimera-deploy --attach", file=sys.stderr)
        return 2
    try:
        return attach()
    except KeyboardInterrupt:
        # Ctrl+C до начала наблюдения: deploy это тоже не касается.
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
