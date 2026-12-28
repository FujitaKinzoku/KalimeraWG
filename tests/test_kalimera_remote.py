"""Команды FRONT и EXIT с ENTRY: программа kalimera-remote и её подключение.

Требование владельца: работать со всеми серверами каскада с ENTRY. Команда
другого сервера, введённая на ENTRY, уходит туда по отдельным ключам ENTRY:
просмотр - без пароля, изменения, профили и ссылки - после пароля sudo. Здесь
проверяется, какие формы команд идут через канал и каким ключом, что запрос не
виден в командной строке SSH, что без установленного канала SSH не открывается
(отказ в ключе считает Fail2Ban), что вывод другого сервера очищается от
управляющих знаков, и подключение в роли, шлюзе и оболочке.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
PROGRAM = ROOT / "roles" / "cascade_check" / "templates" / "kalimera-remote.py.j2"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
SHELL_TOOLS = ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2"
CASCADE_TASKS = ROOT / "roles" / "cascade_check" / "tasks" / "main.yml"
CASCADE_DEFAULTS = ROOT / "roles" / "cascade_check" / "defaults" / "main.yml"
INTEGRITY = ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2"
BASH = shutil.which("bash")
EXIT_HOST, STANDBY_HOST, FRONT_HOST, PORT = "198.51.100.20", "198.51.100.40", "203.0.113.30", 56777
VIEW_PUB = "ssh-ed25519 AAAAVIEWKEY"
ADMIN_PUB = "ssh-ed25519 AAAAADMINKEY"
# Все команды, которые знает шлюз: по подставной программе на каждую.
TOOLS = (
    "kalimera-domains",
    "kalimera-status", "kalimera-test", "awg-health", "server-audit", "maintenance", "update-all", "vpn-user",
    "awg-mobile", "awg-old", "dns-status", "dot-switch", "doh-switch", "reality-dest-switch", "ru-domain",
    "se-domain", "entry-domain", "proxy-domain", "warp-bypass", "proxy-address", "ru-proxy", "ru-proxy-set",
    "ru-direct-ports", "domain-route", "f2b-reset", "ssh-key-audit", "kalimera-secretctl", "self-heal",
    "cascade-check", "kalimera-updates", "transport-guard", "reverse-probe", "exit-warp", "exit-path",
    "proxy-trackers", "client-direct", "vless-user", "soax-auto", "telegram-test", "fail2ban-client",
    "cascade-maintenance", "kalimera-settings", "entry-address",
)


def environment() -> jinja2.Environment:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    env.filters["bool"] = lambda value: value is True or str(value).lower() in ("true", "yes", "1")
    env.filters["to_json"] = lambda value: json.dumps(value, ensure_ascii=False)
    env.filters["quote"] = lambda value: shlex.quote(str(value))
    return env


def render(path: Path, **variables: object) -> str:
    return environment().from_string(path.read_text(encoding="utf-8")).render(**variables)


def program_text(role: str, front: bool = True, standby: bool = True, **overrides: object) -> str:
    values = {
        "awg_node_role": role,
        "cascade_check_exit_host": EXIT_HOST, "cascade_check_exit_port": PORT,
        "cascade_check_standby_present": standby, "cascade_check_standby_host": STANDBY_HOST if standby else "",
        "cascade_check_standby_port": PORT,
        "cascade_check_front_present": front, "cascade_check_front_host": FRONT_HOST if front else "",
        "cascade_check_front_port": PORT,
    }
    values.update(overrides)
    return render(PROGRAM, **values)


def program(role: str, **options: object) -> dict:
    namespace: dict = {"__name__": "kalimera_remote_under_test"}
    exec(compile(program_text(role, **options), "kalimera-remote", "exec"), namespace)
    return namespace


class FakeGateway:
    """Настоящий шлюз администратора с подставными программами: проверяет аргументы, как на сервере."""

    def __init__(self, root: Path, role: str, tier: str = "open") -> None:
        self.bin = root / f"bin-{role}-{tier}"
        self.bin.mkdir(parents=True, exist_ok=True)
        for name in TOOLS + ("kalimera-remote", "deploy"):
            tool = self.bin / name
            tool.write_text('#!/usr/bin/env bash\nprintf "%s" "$(basename "$0")"; printf " %s" "$@"; echo\n'
                            '[[ -t 0 ]] || cat >"$0.stdin"\n', encoding="utf-8")
            tool.chmod(0o755)
        text = render(GATEWAY, awg_node_role=role, security_controller_repo_path=str(self.bin),
                      security_admin_command_tier=tier,
                      security_admin_password_command_path="/usr/local/libexec/kalimera-admin-password")
        text = text.replace("[[ $EUID -eq 0 ]]", "true")
        text = text.replace("/usr/local/libexec/kalimera-remote", str(self.bin / "kalimera-remote"))
        text = text.replace("/usr/local/sbin/", f"{self.bin}/").replace("/usr/bin/fail2ban-client",
                                                                       str(self.bin / "fail2ban-client"))
        self.path = root / f"gateway-{role}-{tier}"
        self.path.write_text(text, encoding="utf-8")
        self.path.chmod(0o755)

    def run(self, *arguments: str, data: bytes = b"", kind: str = "") -> subprocess.CompletedProcess:
        # kind - каким ключом ENTRY открыт канал: его сообщает шлюзу kalimera-remote
        # на FRONT и EXIT. Без него шлюз запущен оператором самого сервера.
        environment = dict(os.environ, KALIMERA_REMOTE_KIND=kind) if kind else None
        return subprocess.run([BASH, str(self.path), *arguments], capture_output=True, input=data, timeout=30,
                              env=environment)

    def accepts(self, *arguments: str) -> bool:
        """Принимает ли шлюз форму, пришедшую по каналу ENTRY.

        Изменение шлюз под именем без пароля выполняет только по ключу изменений,
        поэтому форма запускается так, как её запускает программа канала: с видом
        ключа, который канал даёт этой форме.
        """
        result = self.run(*arguments, kind=channel_kind(list(arguments)))
        return result.returncode == 0 and result.stdout.decode("utf-8").startswith(arguments[0])


CHANNEL: dict = {}


def channel_kind(argv: list) -> str:
    """Вид ключа, с которым канал выполняет форму на сервере: admin или view (как в serve)."""
    if not CHANNEL:
        CHANNEL.update(program("front"))
    verdict = CHANNEL["classify"](argv) if CHANNEL["valid_arguments"](argv) else None
    return verdict[0] if verdict else "view"


VIEW = (
    ["kalimera-status"], ["kalimera-status", "--login"], ["kalimera-status", "--commands"], ["kalimera-test"],
    ["awg-health"], ["awg-health", "--strict"], ["server-audit"], ["server-audit", "--quiet"],
    ["self-heal"], ["self-heal", "status"], ["kalimera-updates"], ["kalimera-updates", "check"],
    ["fail2ban-client", "status"], ["fail2ban-client", "status", "sshd"], ["f2b-reset"], ["f2b-reset", "status"],
    ["ssh-key-audit"], ["ssh-key-audit", "status"], ["kalimera-secretctl", "check"],
    ["kalimera-secretctl", "status"], ["kalimera-secretctl", "verify"],
    ["transport-guard"], ["transport-guard", "status"], ["reverse-probe"], ["reverse-probe", "status"],
    ["exit-warp"], ["exit-warp", "status"], ["exit-warp", "check"],
    ["vless-user", "list"], ["vless-user", "list", "--json"],
    ["vless-user", "route", "example.com"], ["vless-user", "route", "--json", "example.com", "a.example.org"],
    ["vless-user", "direct", "phone"], ["vless-user", "direct", "phone", "show"],
    ["vless-user", "direct", "phone", "check", "example.com", "vk.com"],
    # Состояние подписок и набор профилей: только чтение.
    ["vless-user", "status"], ["vless-user", "status", "--json"], ["vless-user", "profiles"],
    ["vless-user", "domains"], ["vless-user", "domains", "--json"],
    ["cascade-maintenance"], ["cascade-maintenance", "status"], ["cascade-maintenance", "status", "--json"],
    ["kalimera-settings"], ["kalimera-settings", "--json"],
)
ADMIN = (
    ["vless-user", "domains", "replace", "cdn.example.com"], ["vless-user", "domains", "restore", "cdn.example.com"],
    ["self-heal", "run"], ["self-heal", "on"], ["self-heal", "off"], ["kalimera-updates", "install", "kernel"],
    ["maintenance"], ["update-all"], ["f2b-reset", "--all"], ["f2b-reset", "203.0.113.7"],
    ["kalimera-secretctl", "seal"], ["exit-warp", "on"], ["exit-warp", "off"],
    ["exit-warp", "transport", "masque"], ["exit-warp", "transport", "wireguard"], ["exit-warp", "transport", "auto"],
    ["telegram-test"],
    ["vless-user", "create", "phone"], ["vless-user", "create", "phone", "cdn"],
    ["vless-user", "export", "phone"], ["vless-user", "export", "phone", "--direct", "gov,banks"],
    ["vless-user", "export", "phone", "--direct", "none"],
    ["vless-user", "subscription", "phone"], ["vless-user", "subscription", "phone", "--new"],
    ["vless-user", "subscription", "phone", "--open"], ["vless-user", "subscription", "phone", "--open", "3"],
    ["vless-user", "subscription", "phone", "--new", "--open", "24"],
    ["vless-user", "subscription", "phone", "--close"], ["vless-user", "subscription", "phone", "--off"],
    ["vless-user", "auto", "phone", "--forget"],
    ["vless-user", "direct", "phone", "add", "example.com"], ["vless-user", "direct", "phone", "exclude", "vk.com"],
    ["vless-user", "direct", "phone", "restore", "vk.com"], ["vless-user", "direct", "phone", "groups", "gov,banks"],
    ["vless-user", "direct", "phone", "groups", "default"], ["vless-user", "direct", "phone", "reset"],
    ["vless-user", "delete", "phone", "--yes"],
    # Несколько устройств одной командой и пакет резервов между каскадами.
    ["vless-user", "create", "phone", "tablet"], ["vless-user", "create", "phone", "tablet", "direct"],
    ["vless-user", "delete", "phone", "tablet", "--yes"], ["vless-user", "subscription", "phone", "tablet"],
    ["vless-user", "subscription", "phone", "tablet", "--open", "24"],
    ["vless-user", "subscription", "phone", "tablet", "--close"], ["vless-user", "bundle", "phone"],
    ["vless-user", "bundle", "phone", "tablet", "laptop"],
    # Набор профилей и свой список сразу нескольким устройствам (ИМЯ,ИМЯ).
    ["vless-user", "profiles", "--all", "auto,main,reserve"], ["vless-user", "profiles", "--all", "auto"],
    ["vless-user", "profiles", "--all", "all"], ["vless-user", "profiles", "phone", "main,reserve"],
    ["vless-user", "profiles", "phone,tablet", "common"], ["vless-user", "profiles", "phone,tablet", "auto"],
    # Профили запасного CDN и канала через бакет: есть ли они у FRONT, решает сам vless-user.
    ["vless-user", "profiles", "--all", "auto,main,spare,reserve"], ["vless-user", "profiles", "phone", "spare"],
    ["vless-user", "profiles", "phone", "auto,main,spare,reserve,bucket"],
    ["vless-user", "direct", "phone,tablet", "add", "example.com"],
    ["vless-user", "direct", "phone,tablet", "exclude", "vk.com", "ok.ru"],
    ["vless-user", "direct", "phone,tablet", "restore", "vk.com"],
    ["vless-user", "direct", "phone,tablet", "groups", "gov,banks"],
    ["vless-user", "direct", "phone,tablet", "groups", "default"], ["vless-user", "direct", "phone,tablet", "reset"],
    # Отметка плановых работ: её ставит и снимает cascade-maintenance на ENTRY.
    ["cascade-maintenance", "mark", "begin", "60"], ["cascade-maintenance", "mark", "begin", "720"],
    ["cascade-maintenance", "mark", "end"],
)
REFUSED = (
    [], ["bash"], ["sh", "-c", "id"], ["vless-user"], ["vless-user", "backup"], ["vless-user", "sync"],
    ["vless-user", "subscription-refresh"], ["vless-user", "client-direct-receive"],
    ["vless-user", "--", "client-direct-receive"], ["vless-user", "list", "client-direct-receive"],
    ["vless-user", "export", "phone", "--direct=gov"], ["vless-user", "export", "../etc"],
    ["vless-user", "auto", "phone", "/etc/shadow"], ["vless-user", "auto", "phone", "r1.json"],
    ["vless-user", "direct", "phone", "add"], ["vless-user", "direct", "phone", "add", "bad domain"],
    ["vless-user", "subscription", "phone", "--open", "--open"], ["vless-user", "subscription", "phone", "--force"],
    ["vless-user", "route"], ["vless-user", "route", "--json"],
    ["vless-user", "create", "phone", "phone"], ["vless-user", "create", "phone", "tablet", "--yes"],
    ["vless-user", "delete", "--yes"], ["vless-user", "delete", "phone", "phone", "--yes"],
    ["vless-user", "delete", "phone", "--yes", "tablet"], ["vless-user", "subscription", "phone", "--open", "3", "tablet"],
    ["vless-user", "bundle"], ["vless-user", "bundle", "phone", "--open"], ["vless-user", "bundle", "phone", "-"],
    ["vless-user", "bundle-import", "phone"], ["vless-user", "bundle-import", "--open", "--open"],
    ["vless-user", "bundle-import", "--new"], ["vless-user", "create", *[f"d{index}" for index in range(51)]],
    ["vless-user", "status", "phone"], ["vless-user", "status", "--all"], ["vless-user", "profiles", "phone"],
    ["vless-user", "domains", "replace"], ["vless-user", "domains", "replace", "a b"], ["vless-user", "domains", "drop", "cdn.example.com"],
    ["vless-user", "domains", "replace", "cdn.example.com", "cdn2.example.com"], ["vless-user", "domains", "show", "cdn.example.com"],
    ["vless-user", "profiles", "--all"], ["vless-user", "profiles", "--all", "common"],
    ["vless-user", "profiles", "--all", "auto", "phone"], ["vless-user", "profiles", "phone", "auto,bogus"],
    ["vless-user", "profiles", "phone", "auto,auto,auto,auto,auto,auto"], ["vless-user", "profiles", "phone,phone", "auto"],
    ["vless-user", "profiles", "phone", "auto,spear"], ["vless-user", "profiles", "--all", "spare;main"],
    ["vless-user", "profiles", "phone,", "auto"], ["vless-user", "profiles", "phone", "auto", "--yes"],
    ["vless-user", "direct", "phone,tablet"], ["vless-user", "direct", "phone,tablet", "show"],
    ["vless-user", "direct", "phone,tablet", "check", "example.com"], ["vless-user", "direct", "phone,phone", "reset"],
    ["vless-user", "direct", "phone,tablet", "add"], ["vless-user", "direct", ",phone", "reset"],
    ["vless-user", "direct", ",".join(f"d{index}" for index in range(51)), "reset"],
    ["kalimera-secretctl", "unlock"], ["kalimera-secretctl", "adopt"], ["kalimera-secretctl", "link"],
    ["kalimera-secretctl", "seal", "--recovery-share-file", "/tmp/x"],
    ["self-heal", "--scheduled"], ["maintenance", "--scheduled"], ["exit-warp", "tick"], ["exit-warp", "down"],
    ["transport-guard", "tick"], ["reverse-probe", "tick"], ["telegram-test", "--notify", "x"],
    ["ssh-key-audit", "delete", "SHA256:abc"], ["kalimera-deploy", "--resume"], ["cascade-reboot", "--yes"],
    ["vpn-user", "list"], ["ru-domain", "add", "example.com"], ["controller-backup"], ["controller-backup", "key"],
    ["kalimera-status", "--render", "x"], ["f2b-reset", "999.1.1.1"], ["update-all", "--help"],
    # Работы на другом сервере начинает и заканчивает только ENTRY: через канал
    # идёт одна отметка, без текста причины и с числом минут.
    ["cascade-maintenance", "start"], ["cascade-maintenance", "start", "exit"], ["cascade-maintenance", "finish"],
    ["cascade-maintenance", "finish", "--force"], ["cascade-maintenance", "mark", "begin"],
    ["cascade-maintenance", "mark", "begin", "0"], ["cascade-maintenance", "mark", "begin", "60", "причина"],
    ["cascade-maintenance", "mark", "begin", "1e3"], ["cascade-maintenance", "mark", "end", "5"],
    ["kalimera-settings", "layers"], ["kalimera-settings", "--report"],
)


class FormTests(unittest.TestCase):
    """Какие формы идут через канал и каким ключом."""

    def setUp(self) -> None:
        self.ns = program("front")

    def test_view_change_and_refused_forms(self) -> None:
        classify = self.ns["classify"]
        for argv in VIEW:
            with self.subTest(view=argv):
                self.assertEqual(classify(argv), ("view", False))
        for argv in ADMIN + (["controller-backup", "export"],):
            with self.subTest(admin=argv):
                self.assertEqual(classify(argv), ("admin", False))
        # Профили резервов идут в stdin: путь к файлу другого сервера не передаётся.
        self.assertEqual(classify(["vless-user", "auto", "phone", "-"]), ("admin", True))
        self.assertEqual(classify(["vless-user", "auto", "phone", "-", "--direct", "none"]), ("admin", True))
        # Пакет резервов другого каскада - тоже в stdin.
        for argv in (["vless-user", "bundle-import"], ["vless-user", "bundle-import", "--open"],
                     ["vless-user", "bundle-import", "--open", "24"]):
            self.assertEqual(classify(argv), ("admin", True), argv)
        self.assertEqual(classify(["vless-user", "create", *[f"d{index}" for index in range(50)]]), ("admin", False))
        for argv in REFUSED:
            with self.subTest(refused=argv):
                self.assertIsNone(classify(argv))

    def test_nothing_that_prints_a_secret_is_a_view_form(self) -> None:
        classify = self.ns["classify"]
        for argv in (["vless-user", "export", "phone"], ["vless-user", "create", "phone"],
                     ["vless-user", "subscription", "phone"], ["vless-user", "auto", "phone", "-"],
                     ["controller-backup", "export"]):
            self.assertEqual(classify(argv)[0], "admin", argv)

    def test_arguments_are_bounded_and_free_of_control_characters(self) -> None:
        valid = self.ns["valid_arguments"]
        self.assertTrue(valid(["vless-user", "list"]))
        for bad in ([], "vless-user list", ["vless-user", ""], ["vless-user", 5], ["vless-user", "a\nb"],
                    ["vless-user", "a\x1b[2J"], ["vless-user", "x" * 600], ["a"] * 400):
            with self.subTest(bad=str(bad)[:40]):
                self.assertFalse(valid(bad))

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_every_form_is_one_the_gateway_of_that_server_accepts(self) -> None:
        # Канал не знает форм, которых не знает шлюз самого сервера: иначе меню
        # предлагало бы команду, которая на сервере закончится отказом.
        with tempfile.TemporaryDirectory() as directory:
            gateways = {role: FakeGateway(Path(directory), role) for role in ("front", "exit")}
            for argv in VIEW + ADMIN + (["vless-user", "auto", "phone", "-"],):
                role = "exit" if argv[0] in ("exit-warp", "transport-guard", "reverse-probe") else "front"
                with self.subTest(argv=argv):
                    self.assertTrue(gateways[role].accepts(*argv), gateways[role].run(*argv).stderr.decode())
            export = gateways["front"].run("controller-backup", "export")
            self.assertIn("Копии состояния контроллера на этом сервере нет", export.stderr.decode())

    def test_command_line_of_the_program(self) -> None:
        def run(*arguments: str) -> tuple[int, str]:
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["kalimera-remote", *arguments]), contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(io.StringIO()):
                try:
                    code = self.ns["main"]()
                except SystemExit as stop:
                    code = stop.code
            return code, out.getvalue().strip()

        self.assertEqual(run("classify", "vless-user", "list"), (0, "view"))
        self.assertEqual(run("classify", "vless-user", "export", "phone"), (0, "admin"))
        self.assertEqual(run("classify", "vless-user", "backup"), (2, "refused"))
        self.assertEqual(run("classify"), (2, "refused"))
        self.assertEqual(run("forms")[0], 0)
        for arguments in ((), ("serve",), ("serve", "root"), ("call", "front", "vless-user", "list"),
                          ("call", "--tier", "root", "--", "front", "vless-user", "list")):
            self.assertEqual(run(*arguments)[0], 2, arguments)


class OutputTests(unittest.TestCase):
    """Вывод другого сервера в терминале ENTRY: цвет остаётся, управление экраном - нет."""

    def setUp(self) -> None:
        self.ns = program("entry")

    def test_colour_stays_and_other_control_sequences_go(self) -> None:
        clean = self.ns["clean_text"]
        self.assertEqual(clean("\x1b[32mготово\x1b[0m\n"), "\x1b[32mготово\x1b[0m\n")
        # Очистка экрана, перемещение курсора, заголовок окна, запись в буфер
        # обмена (OSC 52), сброс терминала, смена набора знаков, возврат каретки.
        for dirty in ("a\x1b[2Jb", "a\x1b[1;1Hb", "a\x1b]0;заголовок\x07b", "a\x1b]52;c;QUJD\x1b\\b",
                      "a\x1bcb", "a\x1b(Bb", "a\rb", "a\x07b", "a\x00b", "a\x9bb", "a\x1b[?1049hb"):
            with self.subTest(dirty=repr(dirty)):
                self.assertEqual(clean(dirty), "ab")
        self.assertEqual(clean("строка\tс табуляцией\nи переводом"), "строка\tс табуляцией\nи переводом")
        self.assertEqual(clean("хвост\x1b[31"), "хвост")

    def test_terminal_stream_is_cleaned_by_lines_and_a_pipe_is_left_alone(self) -> None:
        sink = io.BytesIO()
        relay = self.ns["Relay"](sink, True)
        relay.feed("первая\nвто".encode())
        self.assertEqual(sink.getvalue().decode(), "первая\n")
        relay.feed("рая \x1b[2J".encode())
        relay.idle()
        # Незаконченная управляющая последовательность ждёт продолжения.
        self.assertEqual(sink.getvalue().decode(), "первая\n")
        relay.feed(b"\n")
        relay.close()
        self.assertEqual(sink.getvalue().decode(), "первая\nвторая \n")
        raw = io.BytesIO()
        pipe = self.ns["Relay"](raw, False)
        pipe.feed(b"\x00\x1b[2J\xff binary")
        pipe.close()
        self.assertEqual(raw.getvalue(), b"\x00\x1b[2J\xff binary")

    def test_progress_without_a_newline_is_shown_when_the_line_pauses(self) -> None:
        sink = io.BytesIO()
        relay = self.ns["Relay"](sink, True)
        relay.feed("Проверка...".encode())
        self.assertEqual(sink.getvalue(), b"")
        relay.idle()
        self.assertEqual(sink.getvalue().decode(), "Проверка...")

    def test_remote_program_sees_a_terminal_only_when_entry_has_one(self) -> None:
        remote = program("front")
        environment_of, size_of = remote["child_environment"], remote["terminal_size"]
        plain = environment_of(None)
        self.assertEqual(plain["TERM"], "dumb")
        self.assertEqual(size_of({"columns": 120, "lines": 40}), (120, 40))
        fancy = environment_of((120, 40))
        self.assertEqual((fancy["TERM"], fancy["COLUMNS"], fancy["LINES"]), ("xterm-256color", "120", "40"))
        for bad in ({"columns": "120", "lines": 40}, {"columns": 5, "lines": 40}, {"columns": 9999, "lines": 40},
                    {}, "tty", {"columns": 120}, {"columns": True, "lines": 40}, None):
            self.assertIsNone(size_of(bad), bad)
        # Окружение собирается заново: от ключа ENTRY и sudo в него ничего не попадает.
        # Вид вывода переменной не навязывается: вложенные команды, чей вывод
        # разбирают другие программы, остаются с прежним текстом.
        self.assertEqual(set(plain), {"PATH", "HOME", "LOGNAME", "USER", "LANG", "LESSHISTFILE", "PAGER",
                                      "SYSTEMD_PAGER", "TERM", "KALIMERA_REMOTE_KIND"})
        # Шлюз сервера узнаёт, каким ключом открыт канал; всё незнакомое - просмотр.
        self.assertEqual(plain["KALIMERA_REMOTE_KIND"], "view")
        self.assertEqual(environment_of(None, "admin")["KALIMERA_REMOTE_KIND"], "admin")
        self.assertEqual(environment_of((120, 40), "root")["KALIMERA_REMOTE_KIND"], "view")
        self.assertEqual((plain["LESSHISTFILE"], plain["PAGER"]), ("-", "cat"))
        self.assertNotIn("KALIMERA_REPORT_STYLE", fancy)

    def test_output_without_newlines_is_not_kept_in_memory(self) -> None:
        sink = io.BytesIO()
        relay = self.ns["Relay"](sink, True)
        limit = self.ns["MAX_PENDING_CHARS"]
        relay.feed(b"x" * (limit + 10))
        self.assertEqual(len(sink.getvalue()), limit + 10)
        self.assertEqual(relay.pending, "")


class Stream:
    """Замена sys.stdout и sys.stderr: текст и байты в одном буфере."""

    def __init__(self, terminal: bool = False) -> None:
        self.buffer = io.BytesIO()
        self.terminal = terminal

    def write(self, text: str) -> int:
        self.buffer.write(text.encode("utf-8"))
        return len(text)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return self.terminal

    def text(self) -> str:
        return self.buffer.getvalue().decode("utf-8", "replace")


FAKE_SSH = """\
#!/usr/bin/env python3
# Подставной ssh: вместо сети запускает программу сервера с тем ключом, который назван в -i.
import os, sys
state = {state!r}
arguments = sys.argv[1:]
with open(os.path.join(state, "ssh-calls.log"), "a", encoding="utf-8") as log:
    log.write(" ".join(arguments) + "\\n")
failures = {{
    "ssh-denied": "kalimera-report@203.0.113.30: Permission denied (publickey).",
    "ssh-down": "ssh: connect to host 203.0.113.30 port 56777: Connection timed out",
    "ssh-host-key": "No ED25519 host key is known for [203.0.113.30]:56777 and you have requested strict checking."
                    "\\nHost key verification failed.",
    "ssh-reset": "kex_exchange_identification: read: Connection reset by peer",
    "ssh-session": "ошибка: Permission denied при чтении файла\\nclient_loop: send disconnect: Broken pipe",
}}
for name, message in failures.items():
    if os.path.exists(os.path.join(state, name)):
        sys.stderr.write(message + "\\n")
        sys.exit(255)
key = arguments[arguments.index("-i") + 1]
mode = "admin" if os.path.basename(os.path.dirname(key)) == "admin" else "view"
os.geteuid = lambda: 0
namespace = {{"__name__": "remote_side"}}
with open(os.path.join(state, "remote.py"), encoding="utf-8") as handle:
    exec(compile(handle.read(), "kalimera-remote", "exec"), namespace)
namespace["GATEWAY"] = os.path.join(state, "remote-gateway")
sys.exit(namespace["serve"](mode))
"""

REMOTE_GATEWAY = """\
#!/usr/bin/env bash
# Подставной шлюз сервера: записывает вызов, окружение и stdin, отвечает по первой команде.
state={state}
printf '%s\\n' "$*" >>"$state/gateway-calls.log"
env | sort >"$state/gateway-env"
# Свой вывод - терминал или канал.
if [[ -t 1 ]]; then echo tty >"$state/gateway-tty"; else echo pipe >"$state/gateway-tty"; fi
case "$1 ${{2:-}}" in
    'vless-user auto'|'vless-user bundle-import') cat >"$state/gateway-stdin" ;;
    'vless-user list') printf 'phone\\tcdn\\n' ;;
    'vless-user export') printf '{{"secret": "профиль"}}\\n'; echo 'пояснение' >&2 ;;
    'self-heal status') printf 'Состояние: включено\\n\\x1b[2Jскрытое\\n' ;;
    'awg-health --strict') printf '\\x1b[32mOK\\x1b[0m туннель\\n'; exit 3 ;;
    'exit-warp status') printf 'WARP\\n' ;;
    'update-all ') printf 'начало\\n'; sleep 2; printf 'конец\\n' >"$state/update-finished" ;;
    'server-audit ') sleep 30 ;;
    'kalimera-test ') exit 255 ;;
esac
"""


@unittest.skipIf(os.name == "nt" or BASH is None, "нужны bash и python3")
class ChannelTests(unittest.TestCase):
    """ENTRY отправляет команду, сервер выполняет её через свой шлюз."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "bin").mkdir()
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(FAKE_SSH.format(state=str(self.root)), encoding="utf-8")
        ssh.chmod(0o755)
        gateway = self.root / "remote-gateway"
        gateway.write_text(REMOTE_GATEWAY.format(state=shlex.quote(str(self.root))), encoding="utf-8")
        gateway.chmod(0o755)
        (self.root / "remote.py").write_text(program_text("front"), encoding="utf-8")
        self.ns = program("entry")
        (self.root / "admin").mkdir()
        self.view_key, self.admin_key = self.root / "view_ed25519", self.root / "admin" / "id_ed25519"
        for key, public in ((self.view_key, VIEW_PUB), (self.admin_key, ADMIN_PUB)):
            key.write_text("закрытый ключ\n", encoding="utf-8")
            Path(f"{key}.pub").write_text(public + " comment\n", encoding="ascii")
        self.ready = self.root / "ready"
        self.ready.mkdir()
        self.mark("front", FRONT_HOST)
        self.mark("exit", EXIT_HOST)
        self.ns.update(VIEW_KEY=self.view_key, ADMIN_KEY=self.admin_key, READY_DIR=self.ready,
                       SSH=str(self.root / "bin" / "ssh"))

    def mark(self, target: str, host: str, view: str = VIEW_PUB, admin: str = ADMIN_PUB, port: int = PORT) -> None:
        (self.ready / target).write_text(f"{host} {port}\nview {view}\nadmin {admin}\n", encoding="utf-8")

    def call(self, tier: str, target: str, *argv: str, data: bytes = b"", terminal: bool = False) -> tuple:
        out, err = Stream(terminal), Stream(terminal)
        stdin = mock.Mock(buffer=io.BytesIO(data), isatty=lambda: False)
        environment_ = {"PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}", "TERM": "xterm"}
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(sys, "stdout", out), \
                mock.patch.object(sys, "stderr", err), mock.patch.object(sys, "stdin", stdin), \
                mock.patch.dict(os.environ, environment_):
            try:
                code = self.ns["call"](tier, target, list(argv))
            except SystemExit as stop:
                code = stop.code
        return code, out.text(), err.text()

    def log(self, name: str) -> list:
        path = self.root / name
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def test_view_command_runs_on_the_server_without_the_password_tier(self) -> None:
        code, out, err = self.call("open", "front", "vless-user", "list")
        self.assertEqual((code, out, err), (0, "phone\tcdn\n", ""))
        self.assertEqual(self.log("gateway-calls.log"), ["vless-user list"])
        ssh = self.log("ssh-calls.log")[0]
        # Запрос идёт в stdin: команды в строке SSH нет, в журналы она не попадает.
        self.assertNotIn("vless-user", ssh)
        self.assertTrue(ssh.endswith(f"-i {self.view_key} -p {PORT} kalimera-report@{FRONT_HOST}"), ssh)
        # ssh берётся по полному пути, а не из PATH вызывающего.
        self.assertEqual(program("entry")["SSH"], "/usr/bin/ssh")
        for option in ("-F /dev/null", "BatchMode=yes", "IdentitiesOnly=yes", "StrictHostKeyChecking=yes",
                       "PasswordAuthentication=no", "ConnectionAttempts=1", "UserKnownHostsFile="):
            self.assertIn(option, ssh)

    def test_change_needs_the_password_tier_and_uses_the_other_key(self) -> None:
        code, out, err = self.call("open", "front", "vless-user", "export", "phone")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("выполняется с паролем sudo", err)
        self.assertIn("kalimera-admin-password kalimera-on front vless-user export phone", err)
        self.assertEqual(self.log("ssh-calls.log"), [])
        code, out, err = self.call("password", "front", "vless-user", "export", "phone")
        self.assertEqual((code, out, err), (0, '{"secret": "профиль"}\n', "пояснение\n"))
        self.assertIn(f"-i {self.admin_key} ", self.log("ssh-calls.log")[0])

    def test_gateway_learns_which_key_opened_the_channel(self) -> None:
        # Отметку плановых работ шлюз сервера принимает только по ключу изменений:
        # его выдаёт ENTRY после пароля sudo.
        code, _out, err = self.call("password", "front", "cascade-maintenance", "mark", "begin", "30")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self.log("gateway-calls.log")[-1], "cascade-maintenance mark begin 30")
        self.assertIn("KALIMERA_REMOTE_KIND=admin", self.log("gateway-env"))
        # Просмотр остаётся просмотром, каким бы уровнем его ни отправили.
        for tier in ("open", "password"):
            self.assertEqual(self.call(tier, "front", "cascade-maintenance", "status")[0], 0)
            self.assertIn("KALIMERA_REMOTE_KIND=view", self.log("gateway-env"))
            self.assertNotIn("KALIMERA_REMOTE_KIND=admin", self.log("gateway-env"))
        # И на самом сервере: команда просмотра, пришедшая по ключу изменений, прав изменения не получает.
        request = {"version": 1, "argv": ["cascade-maintenance", "status"], "input": "", "terminal": None}
        self.assertEqual(self.serve(program("front"), "admin", request)[0], 0)
        self.assertIn("KALIMERA_REMOTE_KIND=view", self.log("gateway-env"))

    def test_server_refuses_a_change_sent_with_the_view_key(self) -> None:
        # Даже если ENTRY ошибётся и отправит изменение ключом просмотра, сервер
        # различает уровни по ключу.
        with mock.patch.dict(self.ns, {"ADMIN_KEY": self.view_key}):
            self.mark("front", FRONT_HOST, admin=VIEW_PUB)
            code, out, err = self.call("password", "front", "vless-user", "export", "phone")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("только ключом изменений ENTRY", err)
        self.assertEqual(self.log("gateway-calls.log"), [])

    def test_server_checks_the_form_itself(self) -> None:
        remote = program("front")
        for request in (
            {"version": 1, "argv": ["vless-user", "backup"]},
            {"version": 1, "argv": ["bash", "-c", "id"]},
            {"version": 2, "argv": ["vless-user", "list"]},
            {"version": 1, "argv": "vless-user list"},
            {"version": 1, "argv": ["vless-user", "list"], "input": base64.b64encode(b"data").decode()},
            {"version": 1, "argv": ["vless-user", "list"], "input": "не base64"},
            ["vless-user", "list"],
        ):
            err = Stream()
            stdin = mock.Mock(buffer=io.BytesIO(json.dumps(request).encode()))
            with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(sys, "stdin", stdin), \
                    mock.patch.object(sys, "stderr", err), mock.patch.object(sys, "stdout", Stream()), \
                    mock.patch.dict(remote, {"GATEWAY": str(self.root / "remote-gateway")}):
                with self.assertRaises(SystemExit) as stop:
                    remote["serve"]("admin")
            with self.subTest(request=str(request)[:60]):
                self.assertEqual(stop.exception.code, 2)
        self.assertEqual(self.log("gateway-calls.log"), [])
        # Программа сервера не принимает команд на ENTRY, а отправка идёт только с ENTRY.
        with mock.patch.object(os, "geteuid", return_value=0), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.ns["serve"]("view")
            with self.assertRaises(SystemExit):
                remote["call"]("open", "front", ["vless-user", "list"])

    def test_pasted_bundle_ends_at_its_end_line_and_the_rest_is_dropped(self) -> None:
        block = (b"-----BEGIN KALIMERA VLESS RESERVES-----\nQUJD\n-----END KALIMERA VLESS RESERVES-----\n")
        typed = io.BytesIO(block + "Пакет резервов для устройств\n".encode())
        stdin = mock.Mock(buffer=typed, isatty=lambda: True, fileno=lambda: 0)
        out, err = Stream(), Stream()
        environment_ = {"PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}", "TERM": "xterm"}
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(sys, "stdout", out), \
                mock.patch.object(sys, "stderr", err), mock.patch.object(sys, "stdin", stdin), \
                mock.patch.dict(os.environ, environment_), mock.patch("termios.tcflush") as flush:
            code = self.ns["call"]("password", "front", ["vless-user", "bundle-import", "--open", "24"])
        self.assertEqual(code, 0, err.text())
        self.assertEqual((self.root / "gateway-stdin").read_bytes(), block)
        self.assertEqual(typed.tell(), len(block), "строка после END не прочитана")
        flush.assert_called_once()
        self.assertIn("от строки BEGIN до строки END", err.text())
        self.assertNotIn("Ctrl+D", err.text())

    def test_reserve_profiles_travel_in_stdin(self) -> None:
        profiles = json.dumps([{"outbounds": []}]).encode()
        code, _out, err = self.call("password", "front", "vless-user", "auto", "phone", "-", data=profiles)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual((self.root / "gateway-stdin").read_bytes(), profiles)
        self.assertNotIn("outbounds", "".join(self.log("ssh-calls.log")))

    def test_exit_code_and_colour_come_back(self) -> None:
        code, out, _err = self.call("open", "front", "awg-health", "--strict", terminal=True)
        self.assertEqual((code, out), (3, "\x1b[32mOK\x1b[0m туннель\n"))
        environment_ = "\n".join(self.log("gateway-env"))
        self.assertIn("TERM=xterm-256color", environment_)
        self.assertIn("COLUMNS=", environment_)
        # Команда сервера видит терминал, как при запуске на самом сервере. Вид вывода
        # переменной окружения не навязан: вложенные конвейеры печатают текст для программ.
        self.assertEqual(self.log("gateway-tty"), ["tty"])
        self.assertNotIn("KALIMERA_REPORT_STYLE", environment_)
        # В терминале из вывода сервера убирается всё, что управляет экраном.
        code, out, _err = self.call("open", "front", "self-heal", "status", terminal=True)
        self.assertEqual((code, out), (0, "Состояние: включено\nскрытое\n"))
        # Без терминала сервер печатает прежний текст для программ.
        self.call("open", "front", "awg-health", "--strict")
        self.assertEqual(self.log("gateway-tty"), ["pipe"])
        environment_ = "\n".join(self.log("gateway-env"))
        self.assertIn("TERM=dumb", environment_)
        self.assertNotIn("KALIMERA_REPORT_STYLE", environment_)
        # 255 - код самого ssh: команде сервера он не отдаётся.
        self.assertEqual(self.call("open", "front", "kalimera-test")[0], 254)

    def test_targets(self) -> None:
        self.assertEqual(self.call("open", "exit", "exit-warp", "status")[:2], (0, "WARP\n"))
        self.assertIn(f"kalimera-report@{EXIT_HOST}", self.log("ssh-calls.log")[-1])
        for name in ("moon", "entry", "", "front;id"):
            code, _out, err = self.call("open", name, "vless-user", "list")
            self.assertEqual(code, 2, name)
            self.assertIn("front, exit, exit2 (резервный EXIT) или exit3 (третий EXIT)", err)
        without = program("entry", front=False, standby=False)
        with mock.patch.object(os, "geteuid", return_value=0), contextlib.redirect_stderr(io.StringIO()) as err:
            for target in ("front", "exit2", "standby"):
                with self.assertRaises(SystemExit) as stop:
                    without["call"]("open", target, ["awg-health"])
                self.assertEqual(stop.exception.code, 2)
        self.assertIn("В каскаде нет FRONT", err.getvalue())
        self.assertIn("В каскаде нет резервного EXIT", err.getvalue())
        code, _out, err = self.call("open", "front", "vless-user", "backup")
        self.assertEqual(code, 2)
        self.assertIn("Просмотр, без пароля", err)

    def test_ssh_is_not_opened_until_the_channel_is_established(self) -> None:
        # Отказ в ключе на сервере - неудачный вход, их считает Fail2Ban: без
        # отметки deploy, с другим адресом или другим ключом SSH не открывается.
        cases = []
        (self.ready / "front").unlink()
        cases.append(("ещё не установлен", self.call("open", "front", "vless-user", "list")))
        self.mark("front", "203.0.113.99")
        cases.append(("до прежнего адреса", self.call("open", "front", "vless-user", "list")))
        self.mark("front", FRONT_HOST, view="ssh-ed25519 AAAAOLD")
        cases.append(("принимает другой ключ", self.call("open", "front", "vless-user", "list")))
        self.mark("front", FRONT_HOST)
        self.view_key.unlink()
        cases.append(("Ключа просмотра на ENTRY нет", self.call("open", "front", "vless-user", "list")))
        self.admin_key.unlink()
        cases.append(("защищённом хранилище", self.call("password", "front", "vless-user", "export", "phone")))
        for expected, (code, out, err) in cases:
            with self.subTest(expected=expected):
                self.assertEqual((code, out), (1, ""))
                self.assertIn(expected, err)
                self.assertIn("kalimera-deploy --resume", err)
        self.assertEqual(self.log("ssh-calls.log"), [])

    def fail_once(self, flag: str) -> tuple:
        (self.root / flag).write_text("", encoding="utf-8")
        result = self.call("open", "front", "vless-user", "list")
        (self.root / flag).unlink()
        return result

    def mark_of_refusal(self) -> dict | None:
        path = self.ready / "front.blocked"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def test_refused_key_closes_the_channel_for_both_keys_until_the_next_deploy(self) -> None:
        code, _out, err = self.fail_once("ssh-denied")
        self.assertEqual(code, 1)
        self.assertIn("не принял ключ ENTRY", err)
        self.assertEqual((self.mark_of_refusal()["reason"], self.mark_of_refusal()["until"]), ("denied", 0))
        # Сервер уже принимает ключ, но ни один из двух ключей больше не пробует войти:
        # три неудачных входа за сутки - и Fail2Ban закрывает ENTRY доступ к серверу.
        for arguments in (("open", "front", "vless-user", "list"),
                          ("password", "front", "vless-user", "export", "phone")):
            code, _out, err = self.call(*arguments)
            self.assertEqual(code, 1)
            self.assertIn("отказал ключу ENTRY", err)
            self.assertIn("kalimera-deploy --resume", err)
        self.assertEqual(len(self.log("ssh-calls.log")), 1)
        # Отметка лежит рядом с отметкой канала, а не в /run: перезагрузка ENTRY её не снимает.
        # В /run живёт только память о том, что публичный путь до сервера недавно не работал.
        source = PROGRAM.read_text(encoding="utf-8").split("def serve")[0].split("READY_DIR = ")[1]
        self.assertEqual([line for line in source.splitlines() if "/run/" in line],
                         ['ROUTE_DIR = Path("/run/kalimera-remote")'])
        self.assertIn('os.replace(temporary, READY_DIR / f"{target}.blocked")', source)
        # Другой сервер отказ не затрагивает; новая установка канала отметку снимает.
        self.assertEqual(self.call("open", "exit", "exit-warp", "status")[0], 0)
        (self.ready / "front.blocked").unlink()
        self.assertEqual(self.call("open", "front", "vless-user", "list")[0], 0)

    def test_changed_host_key_closes_the_channel_too(self) -> None:
        # Клиент рвёт соединение до входа: на сервере это тоже считает Fail2Ban.
        code, _out, err = self.fail_once("ssh-host-key")
        self.assertEqual(code, 1)
        self.assertIn("не совпал с записанным на ENTRY", err)
        self.assertEqual(self.mark_of_refusal()["reason"], "host-key")
        code, _out, err = self.call("open", "front", "vless-user", "list")
        self.assertEqual(code, 1)
        self.assertIn("сервер заменён или переустановлен", err)
        self.assertEqual(len(self.log("ssh-calls.log")), 1)

    def test_break_before_login_closes_the_channel_for_hours_only(self) -> None:
        # Первый обрыв за сутки закрывает канал только на короткую паузу: один
        # случайный сброс на линии не оставляет сервер без команд.
        code, _out, err = self.fail_once("ssh-reset")
        self.assertEqual(code, 1)
        self.assertIn("оборвалось до входа", err)
        self.assertIn("канал закрыт на 15 мин. Повторите команду после этого срока.", err)
        first = self.mark_of_refusal()
        pause = self.ns["HANDSHAKE_PAUSE_SECONDS"]
        self.assertEqual((first["reason"], first["until"] - first["since"]), ("handshake", pause))
        # Пока идёт пауза, команда до сервера не доходит: повтор сразу истратил
        # бы второй обрыв за сутки.
        code, _out, err = self.call("open", "front", "vless-user", "list")
        self.assertEqual(code, 1)
        self.assertIn("канал закрыт ещё на 15 мин.", err)
        self.assertEqual(len(self.log("ssh-calls.log")), 1)
        # Пауза прошла - канал открыт.
        first.update(since=first["since"] - pause - 1, until=first["until"] - pause - 1)
        (self.ready / "front.blocked").write_text(json.dumps(first), encoding="utf-8")
        self.assertEqual(self.call("open", "front", "vless-user", "list")[0], 0)
        # Второй обрыв за сутки закрывает канал до конца суток от первого: больше
        # двух таких обрывов за сутки сервер не видит.
        code, _out, err = self.fail_once("ssh-reset")
        self.assertEqual(code, 1)
        self.assertIn("канал закрыт на 24 ч.", err)
        mark = self.mark_of_refusal()
        self.assertEqual(mark["reason"], "handshake")
        self.assertEqual(mark["until"], first["since"] + self.ns["HANDSHAKE_WINDOW_SECONDS"])
        self.assertEqual(self.ns["HANDSHAKE_WINDOW_SECONDS"], 2 * self.ns["HANDSHAKE_BLOCK_SECONDS"])
        code, _out, err = self.call("open", "front", "vless-user", "list")
        self.assertEqual(code, 1)
        self.assertIn("канал закрыт ещё на 24 ч.", err)
        self.assertEqual(len(self.log("ssh-calls.log")), 3)
        # Срок вышел - канал открыт; отметка ещё сутки от обрыва остаётся памятью о нём.
        mark["until"] = 1
        (self.ready / "front.blocked").write_text(json.dumps(mark), encoding="utf-8")
        self.assertEqual(self.call("open", "front", "vless-user", "list")[0], 0)
        self.assertEqual(self.mark_of_refusal(), mark)
        # Сутки прошли - отметка снимается сама.
        mark["since"] = 1
        (self.ready / "front.blocked").write_text(json.dumps(mark), encoding="utf-8")
        self.assertEqual(self.call("open", "front", "vless-user", "list")[0], 0)
        self.assertIsNone(self.mark_of_refusal())
        # Нечитаемая отметка закрывает канал, а не открывает его.
        (self.ready / "front.blocked").write_text("мусор", encoding="utf-8")
        self.assertEqual(self.call("open", "front", "vless-user", "list")[0], 1)

    def test_unreachable_server_and_a_dropped_session_do_not_close_the_channel(self) -> None:
        code, _out, err = self.fail_once("ssh-down")
        self.assertEqual(code, 1)
        self.assertIn("FRONT не отвечает по SSH", err)
        self.assertIsNone(self.mark_of_refusal())
        # Обрыв после входа - не отказ в ключе, даже если команда сервера сама
        # напечатала слова «Permission denied».
        code, _out, err = self.fail_once("ssh-session")
        self.assertEqual(code, 1)
        self.assertIn("прервалась во время команды", err)
        self.assertIsNone(self.mark_of_refusal())
        self.assertEqual(self.call("open", "front", "vless-user", "list")[0], 0)

    def test_controller_backup_is_not_printed_into_a_terminal(self) -> None:
        code, out, err = self.call("password", "exit", "controller-backup", "export", terminal=True)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("kalimera-on exit controller-backup export > controller.kbk", err)
        self.assertEqual(self.log("ssh-calls.log"), [])

    def serve(self, remote: dict, mode: str, request: dict | bytes, out: object = None) -> tuple:
        raw = request if isinstance(request, bytes) else json.dumps(request).encode()
        err = Stream()
        previous = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, previous)
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(sys, "stdout", out or Stream()), \
                mock.patch.object(sys, "stdin", mock.Mock(buffer=io.BytesIO(raw))), \
                mock.patch.object(sys, "stderr", err), \
                mock.patch.dict(remote, {"GATEWAY": str(self.root / "remote-gateway")}):
            try:
                code = remote["serve"](mode)
            except SystemExit as stop:
                code = stop.code
        return code, err.text()

    def test_view_is_stopped_at_its_time_limit_and_a_change_never_is(self) -> None:
        remote = program("front")
        remote["TIMEOUTS"] = {"server-audit": 1, "update-all": 1}
        request = {"version": 1, "argv": ["server-audit"], "input": "", "terminal": None}
        code, err = self.serve(remote, "view", request)
        self.assertEqual(code, 124)
        self.assertIn("не закончилась за 1 с и остановлена", err)
        # Изменение дорабатывает до конца, как при запуске на самом сервере.
        code, _err = self.serve(remote, "admin", dict(request, argv=["update-all"]))
        self.assertEqual(code, 0)
        self.assertTrue((self.root / "update-finished").exists())

    def test_deeply_nested_request_is_refused_without_a_traceback(self) -> None:
        code, err = self.serve(program("front"), "admin", b"[" * 200000)
        self.assertEqual((code, err), (2, "Запрос ENTRY не разобран.\n"))

    def test_change_is_finished_on_the_server_when_entry_stops_listening(self) -> None:
        # Изменение не обрывается вместе со связью: сервер дочитывает вывод команды сам.
        remote = program("front")
        request = json.dumps({"version": 1, "argv": ["update-all"], "input": "", "terminal": None}).encode()

        class Closed(io.BytesIO):
            def write(self, _data: bytes) -> int:
                raise BrokenPipeError

        out = Stream()
        out.buffer = Closed()
        previous = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, previous)
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(sys, "stdout", out), \
                mock.patch.object(sys, "stdin", mock.Mock(buffer=io.BytesIO(request))), \
                mock.patch.object(sys, "stderr", Stream()), \
                mock.patch.dict(remote, {"GATEWAY": str(self.root / "remote-gateway")}):
            code = remote["serve"]("admin")
        self.assertEqual(code, 0)
        self.assertTrue((self.root / "update-finished").exists())


class WiringTests(unittest.TestCase):
    """Роль, шлюз и оболочка."""

    def tasks(self) -> dict:
        return {task["name"]: task for task in yaml.safe_load(CASCADE_TASKS.read_text(encoding="utf-8"))}

    def test_each_entry_key_runs_one_command_from_the_entry_address(self) -> None:
        task = self.tasks()["Ключи ENTRY - у каждого адрес ENTRY и одна команда"]
        self.assertEqual(task["ansible.posix.authorized_key"]["key"], "{{ cascade_check_authorized_key_text }}")
        lines_task = yaml.safe_load(CASCADE_TASKS.with_name("entry_keys.yml").read_text(encoding="utf-8"))[0]
        text_expression = lines_task["ansible.builtin.set_fact"]["cascade_check_authorized_key_text"]
        # Разделитель строк - настоящий перевод строки, а не два знака «\n»: в
        # блочной строке YAML Ansible оставлял бы их буквальными, ключи склеивались
        # в одну строку, и sshd принимал только первый (так было с ключом client-direct).
        self.assertIn("| join('\n') }}", text_expression)
        self.assertNotIn("\\n", text_expression)
        raw = CASCADE_TASKS.with_name("entry_keys.yml").read_text(encoding="utf-8")
        self.assertIn('cascade_check_authorized_key_text: "{{', raw)
        self.assertNotIn("join('\\n')", CASCADE_TASKS.read_text(encoding="utf-8"))
        env = environment()
        env.filters["b64decode"] = lambda value: base64.b64decode(value).decode()
        encode = lambda text: base64.b64encode(text.encode()).decode()  # noqa: E731
        values = {
            "security_cascade_report_source_ipv4": "198.51.100.10",
            "cascade_check_report_path": "/usr/local/sbin/kalimera-report",
            "cascade_check_client_direct_command": "/usr/local/sbin/vless-user client-direct-receive",
            "cascade_check_remote_path": "/usr/local/libexec/kalimera-remote",
            "cascade_check_entry_public_key_file": {"content": encode("ssh-ed25519 AAAAREPORT report\n")},
            "cascade_check_client_direct_public_key_file": {"content": encode("ssh-ed25519 AAAADIRECT direct\n")},
            "cascade_check_remote_view_public_key_file": {"content": encode(VIEW_PUB + " view\n")},
            "cascade_check_remote_admin_public_key_file": {"content": encode(ADMIN_PUB + " admin\n")},
        }
        limits = "no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-pty"
        for role, known, count in (("front", True, 4), ("exit", True, 3), ("front", False, 2), ("exit", False, 1)):
            with self.subTest(role=role, known=known):
                scope = dict(values, awg_node_role=role, cascade_check_remote_keys_known=known,
                             cascade_check_tunnel_source_ipv4="")
                for key, expression in lines_task["vars"].items():
                    scope[key] = env.from_string(expression).render(**scope)
                lines = env.from_string(text_expression).render(**scope).split("\n")
                self.assertEqual(len(lines), count)
                for line in lines:
                    self.assertTrue(line.startswith('from="198.51.100.10",command="sudo -n /usr/local/'), line)
                    self.assertRegex(line, rf'",({limits}|restrict) ssh-ed25519 ')
                if known:
                    # restrict: без терминала, пробросов и файла rc - всё, что OpenSSH умеет запретить ключу.
                    self.assertEqual(lines[-2], 'from="198.51.100.10",command="sudo -n /usr/local/libexec/'
                                                f'kalimera-remote serve view",restrict {VIEW_PUB} view')
                    self.assertEqual(lines[-1], 'from="198.51.100.10",command="sudo -n /usr/local/libexec/'
                                                f'kalimera-remote serve admin",restrict {ADMIN_PUB} admin')
        self.assertTrue(task["ansible.posix.authorized_key"]["exclusive"])
        # Перед записью роль сама проверяет, что строк столько, сколько ключей.
        names = [item["name"] for item in yaml.safe_load(
            CASCADE_TASKS.with_name("entry_keys.yml").read_text(encoding="utf-8"))]
        self.assertEqual(names, ["Строки ключей ENTRY для пользователя отчёта",
                                 "Проверка - каждая строка authorized_keys несёт один ключ ENTRY"])
        order = list(self.tasks())
        self.assertLess(order.index("Строки ключей ENTRY для пользователя отчёта и их проверка"),
                        order.index("Ключи ENTRY - у каждого адрес ENTRY и одна команда"))
        checks = (ROOT / "tests" / "check-ansible-filters.yml").read_text(encoding="utf-8")
        self.assertIn("ansible.builtin.include_tasks: tasks/check-entry-keys.yml", checks)

    def test_report_user_may_run_exactly_the_two_serve_forms(self) -> None:
        sudoers = self.tasks()["Право пользователя отчёта - одна команда через sudo без пароля"]
        content = sudoers["ansible.builtin.copy"]["content"]
        env = environment()
        values = {"security_cascade_report_user": "kalimera-report",
                  "cascade_check_report_path": "/usr/local/sbin/kalimera-report",
                  "cascade_check_client_direct_command": "/usr/local/sbin/vless-user client-direct-receive",
                  "cascade_check_remote_path": "/usr/local/libexec/kalimera-remote"}
        rules = lambda **scope: [line for line in env.from_string(content).render(**values, **scope).splitlines()  # noqa: E731
                                 if line and not line.startswith("#")]
        prefix = "kalimera-report ALL=(root) NOPASSWD: "
        self.assertEqual(rules(awg_node_role="exit", cascade_check_remote_enabled=True), [
            prefix + "/usr/local/sbin/kalimera-report --tsv",
            prefix + "/usr/local/libexec/kalimera-remote serve view",
            prefix + "/usr/local/libexec/kalimera-remote serve admin",
        ])
        self.assertEqual(len(rules(awg_node_role="front", cascade_check_remote_enabled=True)), 4)
        # Выключатель убирает оба права.
        self.assertEqual(rules(awg_node_role="exit", cascade_check_remote_enabled=False),
                         [prefix + "/usr/local/sbin/kalimera-report --tsv"])
        self.assertEqual(sudoers["ansible.builtin.copy"]["validate"], "/usr/sbin/visudo -cf %s")

    def test_role_creates_keys_marks_and_removes_them_when_switched_off(self) -> None:
        tasks = self.tasks()
        defaults = yaml.safe_load(CASCADE_DEFAULTS.read_text(encoding="utf-8"))
        self.assertIs(defaults["cascade_check_remote_enabled"], True)
        self.assertEqual(defaults["cascade_check_remote_path"], "/usr/local/libexec/kalimera-remote")
        # Ключ изменений - в каталоге защищённого хранилища, ключ просмотра - рядом с ключом отчёта.
        self.assertTrue(defaults["cascade_check_remote_admin_key_path"].startswith("/etc/awg/"))
        self.assertTrue(defaults["cascade_check_remote_view_key_path"].startswith("/etc/kalimera/cascade-check/"))
        install = tasks["Установка программы команд между серверами каскада"]
        self.assertNotIn("when", install)
        self.assertEqual(install["ansible.builtin.template"]["validate"], "/usr/bin/python3 -I -m py_compile %s")
        for name in ("Ключ просмотра для команд FRONT и EXIT с ENTRY (только kalimera-remote serve view)",
                     "Ключ изменений для команд FRONT и EXIT с ENTRY (только kalimera-remote serve admin)"):
            command = tasks[name]["ansible.builtin.command"]
            self.assertEqual(command["argv"][:6], ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", ""])
            self.assertIn("creates", command)
            self.assertIn("awg_node_role == 'entry'", tasks[name]["when"])
        # Посреди play хранилище не сохраняется: в пакет попал бы наполовину применённый deploy.
        self.assertNotIn("seal]", CASCADE_TASKS.read_text(encoding="utf-8"))
        mark = tasks["Отметка на ENTRY - сервер принимает ключи команд ENTRY"]
        self.assertEqual(mark["delegate_to"], "{{ groups['entry'][0] }}")
        self.assertIn("cascade_check_remote_keys_known | bool", mark["when"])
        content = mark["ansible.builtin.copy"]["content"]
        self.assertTrue(content.startswith("{{ ansible_host }} {{ cascade_check_ssh_port | int }}\nview "))
        self.assertIn("\nadmin ", content)
        # Отметку об отказе сервера снимает только новая установка канала.
        lifted = tasks["Снятие на ENTRY отметки об отказе сервера - канал установлен заново"]
        self.assertEqual(lifted["ansible.builtin.file"]["path"],
                         "{{ cascade_check_remote_ready_dir }}/{{ cascade_check_remote_target }}.blocked")
        self.assertIn("cascade_check_remote_keys_known | bool", lifted["when"])
        # Отметки серверов, которых в каскаде больше нет, убираются.
        stale = tasks["Удаление отметок канала для серверов, которых нет в каскаде"]
        env = environment()
        loop = lambda **scope: env.from_string(stale["loop"]).render(**scope)  # noqa: E731
        self.assertEqual(loop(cascade_check_front_present=True, cascade_check_standby_present=True,
                              cascade_check_third_present=True).strip(), "[]")
        gone = loop(cascade_check_front_present=False, cascade_check_standby_present=False)
        for name in ("'front'", "'exit2'", "'exit3'", "'.blocked'"):
            self.assertIn(name, gone)
        # Без третьего EXIT убираются только его отметки.
        only_third = loop(cascade_check_front_present=True, cascade_check_standby_present=True)
        self.assertIn("'exit3'", only_third)
        self.assertNotIn("'exit2'", only_third)
        gone = tasks["Удаление ключей и отметок команд с ENTRY, когда они выключены"]
        self.assertIn("not (cascade_check_remote_enabled | bool)", gone["when"])
        self.assertIn("item is match('^/etc/(awg|kalimera)/[^/]+')", gone["when"])
        self.assertIn("{{ cascade_check_remote_path | default('/usr/local/libexec/kalimera-remote') }}",
                      INTEGRITY.read_text(encoding="utf-8"))

    def test_target_name_of_the_server(self) -> None:
        expression = yaml.safe_load(CASCADE_DEFAULTS.read_text(encoding="utf-8"))["cascade_check_remote_target"]
        env = environment()
        groups = {"exit": ["exit-managed", "exit-standby-managed"], "front": ["front-managed"]}
        for role, host, expected in (("front", "front-managed", "front"), ("exit", "exit-managed", "exit"),
                                     ("exit", "exit-standby-managed", "exit2")):
            got = env.from_string(expression).render(awg_node_role=role, inventory_hostname=host, groups=groups)
            self.assertEqual(got.strip(), expected)

    def test_program_renders_for_every_role_and_without_optional_servers(self) -> None:
        for role in ("entry", "exit", "front"):
            for front, standby in ((True, True), (False, False)):
                namespace = program(role, front=front, standby=standby)
                expected = {"exit"} | ({"exit2"} if standby else set()) | ({"front"} if front else set())
                self.assertEqual(set(namespace["TARGETS"]), expected if role == "entry" else set())
        self.assertFalse(program("front", cascade_check_remote_enabled=False)["ENABLED"])
        # Без переменных роли (tests/render-shell.yml) программа тоже собирается.
        compile(render(PROGRAM), "kalimera-remote", "exec")
        self.assertNotIn("SSH_ORIGINAL_COMMAND", PROGRAM.read_text(encoding="utf-8"))

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_gateway_passes_its_own_tier_and_only_on_entry(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for tier in ("open", "password"):
                result = FakeGateway(root, "entry", tier).run("kalimera-on", "front", "vless-user", "list")
                self.assertEqual((result.returncode, result.stdout.decode()),
                                 (0, f"kalimera-remote call --tier {tier} -- front vless-user list\n"))
            # Уровень из аргументов команды не берётся: они идут после «--».
            result = FakeGateway(root, "entry").run("kalimera-on", "--tier", "password", "front", "vless-user", "list")
            self.assertEqual(result.stdout.decode(),
                             "kalimera-remote call --tier open -- --tier password front vless-user list\n")
            for role in ("exit", "front"):
                result = FakeGateway(root, role).run("kalimera-on", "front", "vless-user", "list")
                self.assertEqual(result.returncode, 2)
                self.assertIn("выполняются с ENTRY", result.stderr.decode())

    def test_shell_sends_front_and_exit_commands_through_the_channel_on_entry(self) -> None:
        tools = SHELL_TOOLS.read_text(encoding="utf-8")
        entry = render(SHELL_TOOLS, awg_node_role="entry")
        for line in ('function kalimera-on { _kalimera_remote "$@"; }',
                     'function vless-user { _kalimera_remote front vless-user "$@"; }',
                     'function exit-warp { _kalimera_remote exit exit-warp "$@"; }',
                     'function transport-guard { _kalimera_remote exit transport-guard "$@"; }',
                     'function reverse-probe { _kalimera_remote exit reverse-probe "$@"; }',
                     'function domain-route { _kalimera_admin domain-route "$@"; }'):
            self.assertIn(line, entry)
            self.assertEqual(entry.count(line.split(" {")[0] + " {"), 1, line)
        self.assertIn('admin) _kalimera_admin_password kalimera-on "$@" ;;', entry)
        self.assertIn('*) _kalimera_admin kalimera-on "$@" ;;', entry)
        self.assertIn('/usr/local/libexec/kalimera-remote classify "${@:2}"', entry)
        for role in ("exit", "front"):
            other = render(SHELL_TOOLS, awg_node_role=role)
            self.assertNotIn("_kalimera_remote", other)
            self.assertIn('function vless-user { _kalimera_admin vless-user "$@"; }', other)
        self.assertIn('function exit-warp { _kalimera_admin exit-warp "$@"; }', render(SHELL_TOOLS, awg_node_role="exit"))
        # Блок ENTRY один: в нём же стоят прежние команды ENTRY.
        self.assertEqual(tools.count("{% if awg_node_role | default('') == 'entry' %}"), 1)

    @unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
    def test_shell_picks_the_password_tier_by_the_form(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            remote = root / "kalimera-remote"
            remote.write_text(program_text("entry"), encoding="utf-8")
            remote.chmod(0o755)
            tools = render(SHELL_TOOLS, awg_node_role="entry").replace("/usr/local/libexec/kalimera-remote",
                                                                       str(remote))
            start = tools.index("    _kalimera_remote() {")
            body = tools[start:tools.index("    function kalimera-on", start)]
            script = textwrap.dedent(f"""\
                _kalimera_admin() {{ echo "open $*"; }}
                _kalimera_admin_password() {{ echo "password $*"; }}
                {body}
                _kalimera_remote front vless-user list
                _kalimera_remote front vless-user export phone
                _kalimera_remote exit exit-warp off
                _kalimera_remote exit exit-warp status
                _kalimera_remote front vless-user backup
                """)
            result = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.stdout.splitlines(), [
                "open kalimera-on front vless-user list",
                "password kalimera-on front vless-user export phone",
                "password kalimera-on exit exit-warp off",
                "open kalimera-on exit exit-warp status",
                # Форму, которой канал не знает, называет сам шлюз - без пароля.
                "open kalimera-on front vless-user backup",
            ], result.stderr)


if __name__ == "__main__":
    unittest.main()
