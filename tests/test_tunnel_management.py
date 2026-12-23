"""Запасной путь управления EXIT через туннель: настоящие ssh и sshd.

Бан адреса EXIT или заморозка TCP к сети его хостера закрывают SSH на публичный
адрес сервера, а туннель по UDP при этом может работать. Тогда ENTRY входит на
EXIT по его адресу внутри туннеля. Здесь это проверяется на настоящем OpenSSH:
sshd запущен от обычного пользователя на адресах 127.0.0.0/8.

  * 127.0.0.10 - «публичный адрес» EXIT: под ним записан ключ узла;
  * 127.0.0.20 - «адрес EXIT внутри туннеля».

Соединение с любым адресом 127.0.0.x сервер видит с адреса 127.0.0.1. Поэтому
там, где проверяются ограничения по адресу ENTRY (from= ключа, AllowUsers), адрес
отправителя задаётся явно: 127.0.0.30 - «публичный адрес ENTRY», 127.0.0.40 - «его
адрес внутри туннеля». Программы каскада адрес отправителя не задают: в их тестах
сервер различает пути по своему адресу, на который пришло соединение.
"""

from __future__ import annotations

import copy
import getpass
import inspect
import io
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import jinja2
import yaml

import json

import test_cascade_check as cascade
import test_cascade_reboot as reboot
import test_kalimera_remote as remote

MODULE = reboot.MODULE

ROOT = Path(__file__).parents[1]
SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").is_file() else None)
SSH = "/usr/bin/ssh" if Path("/usr/bin/ssh").is_file() else None
KEYGEN = shutil.which("ssh-keygen")
PUBLIC, TUNNEL = "127.0.0.10", "127.0.0.20"
ENTRY_PUBLIC, ENTRY_TUNNEL = "127.0.0.30", "127.0.0.40"
SECURITY = ROOT / "roles" / "security"
CASCADE_ROLE = ROOT / "roles" / "cascade_check"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipIf(os.name == "nt" or not (SSHD and SSH and KEYGEN), "нужны настоящие ssh, sshd и ssh-keygen на Linux")
class SshdCase(unittest.TestCase):
    """Настоящий sshd «на EXIT»: слушает адрес туннеля и, если нужно, публичный адрес."""

    # Принудительная команда ключа: строка отчёта с адресом сервера, на который
    # пришло соединение (третье поле SSH_CONNECTION), и адресом отправителя.
    FORCED = ("cat >/dev/null; set -- $SSH_CONNECTION; "
              "printf 'EXIT\\tOK\\tотвечает\\tадрес сервера %s, отправитель %s\\t\\t\\n' \"$3\" \"$1\"")

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.user = getpass.getuser()
        self.port = free_port()
        self.host_key = self.dir / "host_key"
        self.key = self.dir / "entry_key"
        for path in (self.host_key, self.key):
            subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True, timeout=60)
        self.known_hosts = self.dir / "known_hosts"
        # Ключ узла записан только для публичного адреса, как на настоящем ENTRY.
        host_public = " ".join(Path(f"{self.host_key}.pub").read_text(encoding="ascii").split()[:2])
        self.known_hosts.write_text(f"[{PUBLIC}]:{self.port} {host_public}\n", encoding="ascii")
        self.authorized = self.dir / "authorized_keys"
        self.process: subprocess.Popen | None = None

    def allow(self, sources: str = "127.0.0.1", command: str | None = None) -> None:
        """Строка authorized_keys сервера: откуда принимается ключ ENTRY и что он выполняет."""
        public = Path(f"{self.key}.pub").read_text(encoding="ascii").strip()
        forced = (self.FORCED if command is None else command).replace('"', '\\"')
        self.authorized.write_text(f'from="{sources}",command="{forced}",restrict {public}\n', encoding="utf-8")
        self.authorized.chmod(0o600)

    def start(self, listen: tuple[str, ...] = (TUNNEL,), allow_users: str | None = None,
              refuse_tunnel: bool = False) -> None:
        """Запустить sshd. refuse_tunnel - сервер ещё не обновлён: на адресе туннеля ключ ENTRY не принимается."""
        self.stop()
        users = allow_users if allow_users is not None else f"{self.user}@127.0.0.1"
        config = self.dir / "sshd_config"
        config.write_text(
            "".join(f"ListenAddress {address}:{self.port}\n" for address in listen)
            + f"HostKey {self.host_key}\nPidFile {self.dir / 'sshd.pid'}\n"
            f"AuthorizedKeysFile {self.authorized}\nStrictModes no\nUsePAM no\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
            f"AllowUsers {users}\nLogLevel ERROR\n"
            + (f"Match LocalAddress {TUNNEL}\n    AuthorizedKeysFile /dev/null\n" if refuse_tunnel else ""),
            encoding="utf-8",
        )
        self.process = subprocess.Popen([SSHD, "-D", "-e", "-f", str(config)], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop)
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with socket.create_connection((listen[0], self.port), timeout=1):
                    return
            except OSError:
                time.sleep(0.1)
        self.fail("sshd не запустился")

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None

    def ssh(self, address: str, *options: str, source: str | None = None) -> subprocess.CompletedProcess:
        bind = ["-b", source] if source else []
        return subprocess.run(
            [SSH, "-F", "/dev/null", "-T", *bind, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
             "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
             "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "LogLevel=ERROR", *options,
             "-i", str(self.key), "-p", str(self.port), f"{self.user}@{address}"],
            capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, check=False)

    @property
    def alias(self) -> str:
        return f"HostKeyAlias=[{PUBLIC}]:{self.port}"


class OpenSshRulesTests(SshdCase):
    """На что опирается запасной путь: правила самого OpenSSH."""

    def test_key_is_accepted_from_the_tunnel_address_only_when_listed(self) -> None:
        both = f"{self.user}@{ENTRY_PUBLIC} {self.user}@{ENTRY_TUNNEL}"
        self.start(allow_users=both)
        # Так роль записывает ограничение ключа: адрес ENTRY и его адрес внутри туннеля.
        self.allow(f"{ENTRY_PUBLIC},{ENTRY_TUNNEL}")
        result = self.ssh(TUNNEL, "-o", self.alias, source=ENTRY_TUNNEL)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, f"EXIT\tOK\tотвечает\tадрес сервера {TUNNEL}, отправитель {ENTRY_TUNNEL}\t\t\n")
        # Прежнее ограничение ключа - только публичный адрес ENTRY: из туннеля он не принимается.
        self.allow(ENTRY_PUBLIC)
        result = self.ssh(TUNNEL, "-o", self.alias, source=ENTRY_TUNNEL)
        self.assertEqual(result.returncode, 255)
        self.assertIn("Permission denied", result.stderr)
        # Посторонний адрес не принимается и с новым ограничением.
        self.allow(f"{ENTRY_PUBLIC},{ENTRY_TUNNEL}")
        self.assertEqual(self.ssh(TUNNEL, "-o", self.alias, source="127.0.0.50").returncode, 255)

    def test_report_user_needs_its_own_token_for_the_tunnel_address(self) -> None:
        # AllowUsers пользователя отчёта привязан к адресу: без записи для адреса
        # туннеля sshd отказывает ещё до проверки ключа.
        self.allow(f"{ENTRY_PUBLIC},{ENTRY_TUNNEL}")
        self.start(allow_users=f"{self.user}@{ENTRY_PUBLIC}")
        self.assertEqual(self.ssh(TUNNEL, "-o", self.alias, source=ENTRY_TUNNEL).returncode, 255)
        self.start(allow_users=f"{self.user}@{ENTRY_PUBLIC} {self.user}@{ENTRY_TUNNEL}")
        self.assertEqual(self.ssh(TUNNEL, "-o", self.alias, source=ENTRY_TUNNEL).returncode, 0)

    def test_host_key_of_the_public_address_is_checked_on_the_tunnel_address(self) -> None:
        self.start()
        self.allow()
        # Без имени ключа узла адрес туннеля серверу неизвестен: входа нет.
        result = self.ssh(TUNNEL)
        self.assertEqual(result.returncode, 255)
        self.assertIn("Host key verification failed", result.stderr)
        # Под именем публичного адреса ключ узла сверяется - и чужой сервер не проходит.
        self.assertEqual(self.ssh(TUNNEL, "-o", self.alias).returncode, 0)
        other = self.dir / "other_key"
        subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True, timeout=60)
        other_public = " ".join(Path(f"{other}.pub").read_text(encoding="ascii").split()[:2])
        self.known_hosts.write_text(f"[{PUBLIC}]:{self.port} {other_public}\n", encoding="ascii")
        result = self.ssh(TUNNEL, "-o", self.alias)
        self.assertEqual(result.returncode, 255)
        self.assertIn("REMOTE HOST IDENTIFICATION HAS CHANGED", result.stderr)


class ChannelRouteTests(SshdCase):
    """Канал команд ENTRY (kalimera-remote) с настоящим ssh до настоящего sshd."""

    def setUp(self) -> None:
        super().setUp()
        self.ns = remote.program("entry", cascade_check_exit_host=PUBLIC, cascade_check_exit_port=self.port,
                                 cascade_check_exit_tunnel_host=TUNNEL, cascade_check_standby_present=False,
                                 cascade_check_front_present=False)
        self.ready = self.dir / "ready"
        self.ready.mkdir()
        public = " ".join(Path(f"{self.key}.pub").read_text(encoding="ascii").split()[:2])
        (self.ready / "exit").write_text(f"{PUBLIC} {self.port}\nview {public}\nadmin {public}\n", encoding="utf-8")
        self.ns.update(VIEW_KEY=self.key, ADMIN_KEY=self.key, READY_DIR=self.ready, KNOWN_HOSTS=str(self.known_hosts),
                       REPORT_USER=self.user, ROUTE_DIR=self.dir / "route", ROUTE_PROBE_SECONDS=2, CONNECT_TIMEOUT=5)

    def call(self, *argv: str, tier: str = "open") -> tuple[int, str, str]:
        out, err = remote.Stream(), remote.Stream()
        stdin = mock.Mock(buffer=io.BytesIO(b""), isatty=lambda: False)
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(sys, "stdout", out), \
                mock.patch.object(sys, "stderr", err), mock.patch.object(sys, "stdin", stdin):
            try:
                code = self.ns["call"](tier, "exit", list(argv))
            except SystemExit as stop:
                code = stop.code
        return code, out.text(), err.text()

    def test_command_goes_through_the_tunnel_when_the_public_address_is_closed(self) -> None:
        self.start(listen=(TUNNEL,))
        self.allow()
        code, out, err = self.call("kalimera-status")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, f"EXIT\tOK\tотвечает\tадрес сервера {TUNNEL}, отправитель 127.0.0.1\t\t\n")
        self.assertEqual(err, "EXIT: публичный адрес по SSH не отвечает, команда идёт через туннель.\n")
        self.assertFalse((self.ready / "exit.blocked").exists())
        self.assertTrue(self.ns["tunnel_preferred"]("exit"), "следующая команда не ждёт адрес, который не отвечает")

    def test_public_address_is_used_whenever_it_answers(self) -> None:
        self.start(listen=(PUBLIC, TUNNEL))
        self.allow()
        code, out, err = self.call("kalimera-status")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"EXIT\tOK\tотвечает\tадрес сервера {PUBLIC}, отправитель 127.0.0.1\t\t\n")
        self.assertFalse(self.ns["tunnel_preferred"]("exit"))

    def test_refusal_inside_the_tunnel_does_not_close_the_channel(self) -> None:
        # Сервер ещё не обновлён: ключ ENTRY принимается только с публичного адреса.
        # Отказ через туннель - не отказ ключу ENTRY: канал остаётся открытым.
        self.start(listen=(TUNNEL,), refuse_tunnel=True)
        self.allow()
        code, out, err = self.call("kalimera-status")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("EXIT не ответил и через туннель", err)
        self.assertIn("Permission denied", err)
        self.assertFalse((self.ready / "exit.blocked").exists())
        self.assertFalse(self.ns["tunnel_preferred"]("exit"))

    def test_without_a_tunnel_address_nothing_is_probed(self) -> None:
        # Выключатель или сервер без запасного пути (FRONT): ни пробы порта перед
        # командой, ни открытия туннеля холодного резерва - команда идёт как раньше.
        probe, opener = mock.Mock(return_value=True), mock.Mock()
        self.ns.update(TUNNEL_HOSTS={}, tcp_open=probe, open_resting_path=opener)
        self.assertEqual(self.ns["choose_route"]("exit"), ("direct", False))
        probe.assert_not_called()
        opener.assert_not_called()
        self.assertFalse(self.ns["route_mark"]("exit").exists())

    def test_nothing_changes_when_neither_address_answers(self) -> None:
        self.allow()
        code, out, err = self.call("kalimera-status")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("EXIT не отвечает по SSH", err)
        self.assertNotIn("туннель", err)
        self.assertFalse((self.ready / "exit.blocked").exists())

    def test_no_tunnel_address_means_the_old_behaviour(self) -> None:
        self.start(listen=(TUNNEL,))
        self.allow()
        self.ns["TUNNEL_HOSTS"] = {"exit": ""}
        code, _out, err = self.call("kalimera-status")
        self.assertEqual(code, 1)
        self.assertIn("EXIT не отвечает по SSH", err)

    def test_change_goes_through_the_tunnel_with_the_admin_key(self) -> None:
        self.start(listen=(TUNNEL,))
        self.allow()
        code, out, err = self.call("cascade-maintenance", "mark", "begin", "30", tier="password")
        self.assertEqual(code, 0, err)
        self.assertIn(f"адрес сервера {TUNNEL}", out)

    def test_memory_of_the_failure_is_not_renewed_by_the_commands_themselves(self) -> None:
        # Иначе при частых командах публичный адрес не проверялся бы никогда.
        self.start(listen=(TUNNEL,))
        self.allow()
        self.call("kalimera-status")
        mark = self.ns["route_mark"]("exit")
        first = mark.read_text(encoding="ascii")
        soon = int(time.time()) + 60
        mark.write_text(f"{soon}\n", encoding="ascii")
        code, _out, err = self.call("kalimera-status")
        self.assertEqual(code, 0)
        self.assertEqual(err, "EXIT: публичный адрес по SSH недавно не отвечал, команда идёт через туннель.\n")
        self.assertEqual(mark.read_text(encoding="ascii"), f"{soon}\n", "срок памяти прежний")
        self.assertNotEqual(first, "")

    def test_resting_tunnel_is_opened_for_either_exit_and_kept_open_during_the_command(self) -> None:
        # Отдыхать может и основной путь, когда трафик несёт резервный.
        self.start(listen=(TUNNEL,))
        self.allow(command=f"cat >/dev/null; test -s {self.dir / 'opened'} && echo открыт; sleep 1; echo готово")
        opener = self.dir / "opener"
        opener.write_text(f"#!/bin/sh\necho \"$*\" >>{shlex.quote(str(self.dir / 'opened'))}\n", encoding="utf-8")
        opener.chmod(0o755)
        self.ns.update(PATH_OPENER=str(opener), ROUTE_HOLD_REFRESH_SECONDS=0.3)
        code, out, _err = self.call("kalimera-status")
        self.assertEqual((code, out), (0, "открыт\nготово\n"), "туннель открыт раньше, чем пошла команда")
        opened = (self.dir / "opened").read_text(encoding="utf-8").splitlines()
        self.assertEqual(set(opened), {"check --hold 180"})
        self.assertGreaterEqual(len(opened), 3, "туннель открыт перед командой и открывается заново, пока она идёт")
        # Команда закончилась: туннель больше не держится.
        time.sleep(0.8)
        self.assertEqual(len((self.dir / "opened").read_text(encoding="utf-8").splitlines()), len(opened))

    def test_recent_failure_of_the_public_path_is_remembered_for_a_while(self) -> None:
        self.start(listen=(PUBLIC, TUNNEL))
        self.allow()
        self.ns["prefer_tunnel"]("exit", True)
        code, out, _err = self.call("kalimera-status")
        self.assertEqual(code, 0)
        self.assertIn(f"адрес сервера {TUNNEL}", out)
        # Память короткая: по истечении срока снова проверяется публичный адрес.
        mark = self.ns["route_mark"]("exit")
        mark.write_text(f"{int(time.time()) - 5}\n", encoding="ascii")
        self.assertIn(f"адрес сервера {PUBLIC}", self.call("kalimera-status")[1])
        # Срок дальше положенного не действует.
        mark.write_text(f"{int(time.time()) + 100000}\n", encoding="ascii")
        self.assertFalse(self.ns["tunnel_preferred"]("exit"))


class ReportRouteTests(SshdCase):
    """cascade-check: отчёт сервера настоящим ssh, через туннель - когда публичный адрес молчит."""

    def setUp(self) -> None:
        super().setUp()
        values = dict(cascade.cascade_values(self.dir, self.key), cascade_check_user=self.user,
                      cascade_check_exit_host=PUBLIC, cascade_check_exit_port=self.port,
                      cascade_check_exit_tunnel_host=TUNNEL)
        self.script = self.dir / "cascade-check"
        self.script.write_text(cascade.render(cascade.CASCADE, **values), encoding="utf-8")
        self.rows = self.dir / "rows.tsv"
        self.rows.write_text("", encoding="utf-8")

    def collect(self, tunnel: str = TUNNEL) -> str:
        body = (f"source {shlex.quote(str(self.script))}\nwork={shlex.quote(str(self.dir))}\n"
                f"rows_file={shlex.quote(str(self.rows))}\n"
                f"collect_remote EXIT {PUBLIC} {self.port} {shlex.quote(tunnel)}\ncat \"$rows_file\"\n")
        result = subprocess.run([cascade.bash_path(), "-c", body], capture_output=True, text=True, timeout=120,
                                env={**os.environ, "KALIMERA_REPORT_STYLE": "plain"}, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.rows.write_text("", encoding="utf-8")
        return result.stdout

    def test_report_arrives_through_the_tunnel_and_says_so(self) -> None:
        self.start(listen=(TUNNEL,))
        self.allow()
        rows = [line.split("\t") for line in self.collect().splitlines()]
        self.assertEqual(rows[0][:4], ["EXIT", "OK", "отвечает", f"адрес сервера {TUNNEL}, отправитель 127.0.0.1"])
        self.assertEqual(rows[1][:3], ["EXIT", "WARN", "управление через туннель"])
        self.assertIn("публичный адрес сервера по SSH не отвечает", rows[1][3])
        self.assertIn("отчёт получен по адресу внутри туннеля", rows[1][3])
        self.assertIn("kalimera-deploy --resume --via-tunnel", rows[1][4])
        self.assertEqual(len(rows), 2)

    def test_public_address_gives_the_report_without_remarks(self) -> None:
        self.start(listen=(PUBLIC, TUNNEL))
        self.allow()
        self.assertEqual(self.collect(), f"EXIT\tOK\tотвечает\tадрес сервера {PUBLIC}, отправитель 127.0.0.1\t\t\n")

    def test_failure_of_both_paths_is_the_old_failure_row(self) -> None:
        self.start(listen=(TUNNEL,), refuse_tunnel=True)
        self.allow()
        rows = [line.split("\t") for line in self.collect().splitlines()]
        self.assertEqual([row[:3] for row in rows], [["EXIT", "FAIL", "удалённый отчёт по SSH"]])
        # Причина - отказ публичного пути, как и раньше.
        self.assertIn("Connection refused", rows[0][3])

    def test_report_that_failed_inside_the_tunnel_is_not_trusted(self) -> None:
        # Через туннель пришло начало отчёта, и команда закончилась ошибкой: такой
        # ответ не выдаётся за отчёт сервера, остаётся прежняя строка отказа.
        self.start(listen=(TUNNEL,))
        self.allow(command="cat >/dev/null; printf 'EXIT\\tOK\\tначало отчёта\\t\\t\\t\\n'; exit 7")
        rows = [line.split("\t") for line in self.collect().splitlines()]
        self.assertEqual([row[:3] for row in rows], [["EXIT", "FAIL", "удалённый отчёт по SSH"]])
        self.assertIn("Connection refused", rows[0][3])

    def test_without_a_tunnel_address_nothing_is_retried(self) -> None:
        self.start(listen=(TUNNEL,))
        self.allow()
        rows = [line.split("\t") for line in self.collect(tunnel="").splitlines()]
        self.assertEqual([row[:3] for row in rows], [["EXIT", "FAIL", "удалённый отчёт по SSH"]])

    def test_report_cut_short_on_the_public_address_is_taken_through_the_tunnel(self) -> None:
        # Так выглядит заморозка TCP: соединение открылось, начало отчёта пришло,
        # дальше тишина и обрыв. Обрезанный отчёт не смешивается с полным.
        self.start(listen=(PUBLIC, TUNNEL))
        cut = ("cat >/dev/null; set -- $SSH_CONNECTION; case \"$3\" in "
               f"{PUBLIC}) printf 'EXIT\\tOK\\tначало отчёта\\t\\t\\t\\n'; exit 7 ;; "
               "*) printf 'EXIT\\tOK\\tполный отчёт\\t\\t\\t\\n' ;; esac")
        self.allow(command=cut)
        rows = [line.split("\t") for line in self.collect().splitlines()]
        self.assertEqual([row[2] for row in rows], ["полный отчёт", "управление через туннель"])


class InstallerRouteTests(SshdCase):
    """Установщик: проверка доступа к EXIT с запасным путём, настоящим ssh до настоящего sshd."""

    def setUp(self) -> None:
        super().setUp()
        self.addCleanup(MODULE.TUNNEL_HOSTS.clear)
        MODULE.TUNNEL_HOSTS.clear()
        # ssh установщика берёт известные узлы из каталога пользователя: здесь - свой.
        self.home = self.dir / "home"
        (self.home / ".ssh").mkdir(parents=True)
        shutil.copy(self.known_hosts, self.home / ".ssh" / "known_hosts")
        patcher = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.hosts = {"all": {"children": {
            "entry": {"hosts": {"entry-managed": {"ansible_connection": "local"}}},
            "exit": {"hosts": {"exit-managed": {
                "ansible_host": PUBLIC, "ansible_user": self.user, "ansible_port": self.port,
                "ansible_ssh_private_key_file": str(self.key)}}},
        }}}
        self.opened = mock.patch.object(MODULE, "open_resting_tunnels")
        self.opener = self.opened.start()
        self.addCleanup(self.opened.stop)

    def ssh_options(self) -> list[str]:
        """ssh установщика читает ~/.ssh/known_hosts: каталог пользователя ssh берёт из passwd, а не из HOME."""
        return ["-o", f"UserKnownHostsFile={self.home / '.ssh' / 'known_hosts'}"]

    def verify(self, allow_tunnel: bool, addresses: dict | None = None) -> str | None:
        real = MODULE.SESSION.run

        def run(argv, **options):
            # Тот же вызов ssh, только с файлом известных узлов стенда.
            return real([argv[0], *self.ssh_options(), *argv[1:]], **options)

        error = None
        with mock.patch.object(MODULE.SESSION, "run", side_effect=run):
            try:
                MODULE.verify_saved_inventory_access(
                    self.hosts, False, {"exit-managed": TUNNEL} if addresses is None else addresses, allow_tunnel)
            except SystemExit as stop:
                error = str(stop)
        return error

    def test_exit_that_answers_only_inside_the_tunnel_is_named_and_the_flag_is_offered(self) -> None:
        self.start(listen=(TUNNEL,))
        self.allow(command="true")
        error = self.verify(allow_tunnel=False)
        self.assertIn("Сохранённый управляющий SSH-канал недоступен", error)
        self.assertIn(f"exit-managed: {self.user}@{PUBLIC}:{self.port}", error)
        self.assertIn("По адресу внутри туннеля отвечает: exit-managed", error)
        self.assertIn("kalimera-deploy --resume --via-tunnel", error)
        self.assertEqual(MODULE.TUNNEL_HOSTS, {})
        self.opener.assert_called_once()

    def test_flag_keeps_the_exit_in_the_run_through_the_tunnel(self) -> None:
        self.start(listen=(TUNNEL,))
        self.allow(command="true")
        self.assertIsNone(self.verify(allow_tunnel=True))
        self.assertEqual(MODULE.TUNNEL_HOSTS, {"exit-managed": TUNNEL})

    def test_public_address_that_answers_is_used_even_with_the_flag(self) -> None:
        self.start(listen=(PUBLIC, TUNNEL))
        self.allow(command="true")
        self.assertIsNone(self.verify(allow_tunnel=True))
        self.assertEqual(MODULE.TUNNEL_HOSTS, {})
        self.opener.assert_not_called()

    def test_exit_silent_on_both_addresses_stops_the_run_as_before(self) -> None:
        self.allow(command="true")
        error = self.verify(allow_tunnel=True)
        self.assertIn("Сохранённый управляющий SSH-канал недоступен", error)
        self.assertNotIn("--via-tunnel", error)
        self.assertEqual(MODULE.TUNNEL_HOSTS, {})

    def test_tunnel_is_not_trusted_without_the_recorded_host_key(self) -> None:
        # Ключа узла для публичного адреса нет: по адресу внутри туннеля новый ключ
        # не принимается и в известные узлы не записывается.
        self.start(listen=(TUNNEL,))
        self.allow(command="true")
        known = self.home / ".ssh" / "known_hosts"
        known.write_text("", encoding="ascii")
        error = self.verify(allow_tunnel=True)
        self.assertIn("Сохранённый управляющий SSH-канал недоступен", error)
        self.assertNotIn("По адресу внутри туннеля отвечает", error)
        self.assertEqual(MODULE.TUNNEL_HOSTS, {})
        self.assertEqual(known.read_text(encoding="ascii"), "")

    def test_foreign_server_on_the_tunnel_address_is_not_accepted(self) -> None:
        # Ключ узла сверяется с записанным для публичного адреса: чужой сервер не проходит.
        self.start(listen=(TUNNEL,))
        self.allow(command="true")
        other = self.dir / "other_key"
        subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True, timeout=60)
        public = " ".join(Path(f"{other}.pub").read_text(encoding="ascii").split()[:2])
        (self.home / ".ssh" / "known_hosts").write_text(f"[{PUBLIC}]:{self.port} {public}\n", encoding="ascii")
        error = self.verify(allow_tunnel=True)
        self.assertIn("Сохранённый управляющий SSH-канал недоступен", error)
        self.assertEqual(MODULE.TUNNEL_HOSTS, {})

    def test_without_a_tunnel_address_nothing_is_tried(self) -> None:
        self.start(listen=(TUNNEL,))
        self.allow(command="true")
        error = self.verify(allow_tunnel=True, addresses={})
        self.assertIn("Сохранённый управляющий SSH-канал недоступен", error)
        self.opener.assert_not_called()


class AddressVolumeTests(SshdCase):
    """Проверка адреса EXIT объёмом: настоящий ssh до настоящего sshd.

    Заморозку TCP стенд изображает сервером, который на «публичном» адресе отдаёт
    и принимает первые 16 КБ и замолкает; на адресе внутри туннеля всё проходит.
    """

    FREEZE = 16384

    def setUp(self) -> None:
        super().setUp()
        self.addCleanup(MODULE.TUNNEL_HOSTS.clear)
        MODULE.TUNNEL_HOSTS.clear()
        for name, value in (("ADDRESS_CHECK_ENABLED", True), ("ADDRESS_CHECK_TIMEOUT", 6)):
            patcher = mock.patch.object(MODULE, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        opener = mock.patch.object(MODULE, "open_resting_tunnels")
        opener.start()
        self.addCleanup(opener.stop)
        # Оболочка сервера: на публичном адресе передача объёма замирает после 16 КБ.
        shell = self.dir / "server-shell"
        shell.write_text(
            "#!/bin/sh\nset -- $SSH_CONNECTION\n"
            f"if [ \"$3\" = {PUBLIC} ] && [ -e {shlex.quote(str(self.dir / 'frozen'))} ]; then\n"
            "    case \"$SSH_ORIGINAL_COMMAND\" in\n"
            f"        'head -c '*) head -c {self.FREEZE} /dev/zero; sleep 30; exit 0 ;;\n"
            f"        'wc -c') head -c {self.FREEZE} >/dev/null; sleep 30; exit 0 ;;\n"
            "    esac\nfi\n"
            "exec /bin/sh -c \"${SSH_ORIGINAL_COMMAND:-true}\"\n", encoding="utf-8")
        shell.chmod(0o755)
        self.allow(command=str(shell))
        self.hosts = {"all": {"children": {
            "entry": {"hosts": {"entry-managed": {"ansible_connection": "local"}}},
            "exit": {"hosts": {"exit-managed": {
                "ansible_host": PUBLIC, "ansible_user": self.user, "ansible_port": self.port,
                "ansible_ssh_private_key_file": str(self.key)}}},
        }}}
        real = subprocess.run
        known = ["-o", f"UserKnownHostsFile={self.known_hosts}"]

        def run(argv, **options):
            # Тот же вызов ssh, только с файлом известных узлов стенда.
            return real([argv[0], *known, *argv[1:]] if Path(str(argv[0])).name == "ssh" else argv, **options)

        patcher = mock.patch.object(MODULE.subprocess, "run", side_effect=run)
        patcher.start()
        self.addCleanup(patcher.stop)

    def freeze(self, frozen: bool = True) -> None:
        marker = self.dir / "frozen"
        if frozen:
            marker.write_text("", encoding="utf-8")
        else:
            marker.unlink(missing_ok=True)

    def check(self, tunnel: str = "") -> tuple[int, int]:
        return MODULE.ssh_volume_check(PUBLIC, self.user, self.port, self.key, tunnel)

    def test_open_address_passes_the_volume_both_ways(self) -> None:
        self.start(listen=(PUBLIC, TUNNEL))
        size = MODULE.ADDRESS_CHECK_BYTES
        self.assertGreater(size, 10 * self.FREEZE, "объём проверки заведомо больше порога заморозки")
        self.assertEqual(self.check(), (size, size))
        self.assertEqual(MODULE.volume_problem(size, size), "")

    def test_frozen_address_is_seen_although_a_short_command_passes(self) -> None:
        self.start(listen=(PUBLIC, TUNNEL))
        self.freeze()
        # Короткая команда проходит: по ней адрес выглядит исправным.
        self.assertTrue(MODULE.ssh_connection_works(PUBLIC, self.user, self.port, self.key))
        received, sent = self.check()
        self.assertEqual((received, sent), (self.FREEZE, 0))
        problem = MODULE.volume_problem(received, sent)
        self.assertIn(f"от сервера пришло {self.FREEZE} из {MODULE.ADDRESS_CHECK_BYTES} байт", problem)
        self.assertIn(f"сервер получил 0 из {MODULE.ADDRESS_CHECK_BYTES} байт", problem)
        # Тот же сервер по адресу внутри туннеля объём пропускает.
        size = MODULE.ADDRESS_CHECK_BYTES
        self.assertEqual(self.check(TUNNEL), (size, size))

    def test_closed_address_gives_zero_and_no_exception(self) -> None:
        self.assertEqual(self.check(), (0, 0))

    def test_new_exit_on_a_frozen_address_is_refused_before_anything_changes(self) -> None:
        self.start(listen=(PUBLIC, TUNNEL))
        self.freeze()
        with self.assertRaises(SystemExit) as stop, mock.patch("builtins.print"):
            MODULE.require_exit_address_usable(PUBLIC, self.user, self.port, self.key, "резервный EXIT")
        error = str(stop.exception)
        self.assertIn("соединение открывается, но объём не проходит", error)
        self.assertIn("--no-address-check", error)
        self.assertIn("Ничего не изменено", error)
        self.freeze(False)
        with mock.patch("builtins.print") as printed:
            MODULE.require_exit_address_usable(PUBLIC, self.user, self.port, self.key, "резервный EXIT")
        self.assertIn("пропускает объём в обе стороны", printed.call_args_list[-1].args[0])

    def test_switch_skips_the_check(self) -> None:
        with mock.patch.object(MODULE, "ADDRESS_CHECK_ENABLED", False), \
                mock.patch.object(MODULE, "ssh_volume_check") as check:
            MODULE.require_exit_address_usable(PUBLIC, self.user, self.port, self.key, "резервный EXIT")
        check.assert_not_called()

    def verify(self, allow_tunnel: bool) -> str | None:
        real = MODULE.SESSION.run

        def session(argv, **options):
            return real([argv[0], "-o", f"UserKnownHostsFile={self.known_hosts}", *argv[1:]], **options)

        with mock.patch.object(MODULE.SESSION, "run", side_effect=session):
            try:
                MODULE.verify_saved_inventory_access(self.hosts, False, {"exit-managed": TUNNEL}, allow_tunnel)
            except SystemExit as stop:
                return str(stop)
        return None

    def test_deploy_does_not_start_over_a_frozen_public_path(self) -> None:
        self.start(listen=(PUBLIC, TUNNEL))
        self.freeze()
        error = self.verify(allow_tunnel=False)
        self.assertIn("отвечает, но объём не проходит", error)
        self.assertIn("так выглядит заморозка TCP к сети хостера", error)
        self.assertIn("По адресу внутри туннеля отвечает: exit-managed", error)
        self.assertIn("kalimera-deploy --resume --via-tunnel", error)
        # С ключом тот же запуск идёт через туннель.
        self.assertIsNone(self.verify(allow_tunnel=True))
        self.assertEqual(MODULE.TUNNEL_HOSTS, {"exit-managed": TUNNEL})

    def test_healthy_public_path_is_used_as_before(self) -> None:
        self.start(listen=(PUBLIC, TUNNEL))
        self.assertIsNone(self.verify(allow_tunnel=True))
        self.assertEqual(MODULE.TUNNEL_HOSTS, {})

    def test_check_is_made_for_exit_only_and_is_off_outside_main(self) -> None:
        source = (ROOT / "scripts" / "lib" / "interactive_deploy.py").read_text(encoding="utf-8")
        self.assertIn('if answers and group == "exit" and ADDRESS_CHECK_ENABLED:', source)
        # Функции установщика, вызванные не из main(), в сеть не ходят: проверку включает main().
        self.assertIn("ADDRESS_CHECK_ENABLED = False\n", source)
        self.assertIn("    ADDRESS_CHECK_ENABLED = not args.no_address_check\n", source)
        # Оба пути ввода нового сервера проверяют адрес до первой записи в inventory.
        standby = source[source.index("def prepare_standby_exit_server("):source.index("def enable_standby_exit(")]
        # role - «резервный EXIT» или «третий EXIT»: так сервер назван в сообщениях.
        self.assertIn('require_exit_address_usable(server.host, server.user, server.port, ssh_private, role)',
                      standby)
        self.assertIn('role: str = "резервный EXIT"', standby)
        replace = source[source.index("def replace_exit("):]
        self.assertLess(replace.index('require_exit_address_usable(new_host, new_user, new_port, ssh_private,'),
                        replace.index("# До этой строки inventory и Vault не менялись"))


class InstallerTunnelTests(unittest.TestCase):
    """Установщик: адреса туннеля, настройка ssh для Ansible, условия запуска через туннель."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.production = self.root / "production"
        (self.production / "group_vars" / "all").mkdir(parents=True)
        self.addCleanup(MODULE.TUNNEL_HOSTS.clear)
        self.addCleanup(os.environ.pop, "ANSIBLE_SSH_ARGS", None)
        MODULE.TUNNEL_HOSTS.clear()
        self.hosts = {"all": {"children": {
            "entry": {"hosts": {"entry-managed": {"ansible_connection": "local"}}},
            "exit": {"hosts": {
                "exit-managed": {"ansible_host": "198.51.100.20", "ansible_port": 56777, "ansible_user": "kalimera"},
                "exit-standby-managed": {"ansible_host": "198.51.100.40", "ansible_port": 22, "ansible_user": "kalimera"},
            }},
        }}}

    def write(self, entry: dict, everything: dict | None = None) -> None:
        MODULE.yaml_write(self.production / "group_vars" / "entry.yml", entry)
        MODULE.yaml_write(self.production / "group_vars" / "all" / "main.yml", everything or {"x": 1})

    def test_tunnel_addresses_come_from_the_entry_settings(self) -> None:
        addresses = MODULE.exit_tunnel_addresses
        self.write({"awg3_peer_tunnel_address": "10.77.0.1", "entry_standby_exit_peer_tunnel_address": "10.78.0.1"})
        self.assertEqual(addresses(self.production, self.hosts),
                         {"exit-managed": "10.77.0.1", "exit-standby-managed": "10.78.0.1"})
        # Выключатель: для всего каскада и для одного сервера.
        self.write({"awg3_peer_tunnel_address": "10.77.0.1", "entry_standby_exit_peer_tunnel_address": "10.78.0.1"},
                   {"security_tunnel_management_enabled": False})
        self.assertEqual(addresses(self.production, self.hosts), {})
        self.write({"awg3_peer_tunnel_address": "10.77.0.1", "entry_standby_exit_peer_tunnel_address": "10.78.0.1"})
        self.hosts["all"]["children"]["exit"]["hosts"]["exit-managed"]["security_tunnel_management_enabled"] = False
        self.assertEqual(addresses(self.production, self.hosts), {"exit-standby-managed": "10.78.0.1"})
        # Адрес не задан или записан не адресом: пути нет.
        self.write({"awg3_peer_tunnel_address": "", "entry_standby_exit_peer_tunnel_address": "10.78.0.1; rm -rf /"})
        self.assertEqual(addresses(self.production, self.hosts), {})
        self.assertEqual(addresses(self.production, {"all": {"children": {}}}), {})

    def test_ansible_is_pointed_at_the_tunnel_without_touching_the_inventory(self) -> None:
        MODULE.TUNNEL_HOSTS.update({"exit-managed": "10.77.0.1", "exit-standby-managed": "10.78.0.1"})
        config = self.root / "tunnel.ssh"
        before = yaml.safe_dump(self.hosts)
        with mock.patch.object(MODULE, "TUNNEL_SSH_CONFIG", config):
            MODULE.write_tunnel_ssh_config(self.hosts)
        self.assertEqual(yaml.safe_dump(self.hosts), before, "ansible_host остаётся публичным адресом")
        self.assertEqual(config.read_text(encoding="utf-8"), (
            "Host 198.51.100.20\n    HostName 10.77.0.1\n    HostKeyAlias [198.51.100.20]:56777\n"
            "Host 198.51.100.40\n    HostName 10.78.0.1\n    HostKeyAlias 198.51.100.40\n"))
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        # Остальные параметры ssh - те же, что задаёт ansible.cfg, включая проверку
        # связи ServerAlive: и через туннель пропавший сервер замечается за минуту.
        shared = next(
            line.split("=", 1)[1].strip()
            for line in (ROOT / "ansible.cfg").read_text(encoding="utf-8").splitlines()
            if line.startswith("ssh_args")
        )
        self.assertEqual(os.environ["ANSIBLE_SSH_ARGS"], f"-F {config} {shared}")
        self.assertTrue(shared.startswith("-o ControlMaster=auto -o ControlPersist=60s"), shared)
        self.assertIn("-o ServerAliveInterval=15 -o ServerAliveCountMax=4", shared)
        # Роли узнают о таких серверах и не меняют конфигурацию их туннеля.
        self.assertEqual(MODULE.deferred_arguments(), [
            "-e", json.dumps({"kalimera_tunnel_managed_hosts": ["exit-managed", "exit-standby-managed"]})])

    def test_real_ssh_follows_the_generated_configuration(self) -> None:
        if os.name == "nt" or not SSH:
            self.skipTest("нужен ssh")
        MODULE.TUNNEL_HOSTS["exit-managed"] = "10.77.0.1"
        config = self.root / "tunnel.ssh"
        with mock.patch.object(MODULE, "TUNNEL_SSH_CONFIG", config):
            MODULE.write_tunnel_ssh_config(self.hosts)
        # ssh -G печатает итоговые параметры соединения, ничего не открывая.
        shown = subprocess.run([SSH, "-G", "-F", str(config), "-p", "56777", "kalimera@198.51.100.20"],
                               capture_output=True, text=True, timeout=30, check=True).stdout.splitlines()
        self.assertIn("hostname 10.77.0.1", shown)
        self.assertIn("hostkeyalias [198.51.100.20]:56777", shown)
        other = subprocess.run([SSH, "-G", "-F", str(config), "kalimera@198.51.100.40"],
                               capture_output=True, text=True, timeout=30, check=True).stdout.splitlines()
        self.assertIn("hostname 198.51.100.40", other, "остальные серверы идут как раньше")

    def allowed(self, applied: dict | None, start: str = "aaa", pending: bool = False, local: bool = True,
                **flags: bool) -> str | None:
        MODULE.TUNNEL_HOSTS["exit-managed"] = "10.77.0.1"
        hosts = self.hosts if local else {"all": {"children": {"entry": {"hosts": {"entry-managed": {}}}}}}
        args = mock.Mock(**{attribute: False for _flag, attribute in MODULE.DEFERRAL_BLOCKING_FLAGS})
        for name, value in flags.items():
            setattr(args, name, value)
        with mock.patch.object(MODULE.cascade_state, "applied_revision", return_value=applied), \
                mock.patch.object(MODULE, "ssh_transition_pending", return_value=pending):
            try:
                MODULE.require_tunnel_allowed(args, False, hosts, {}, self.root, start)
            except SystemExit as stop:
                return str(stop)
        return None

    def test_operations_are_refused_with_the_flag_before_anything_is_written(self) -> None:
        # Любая операция сначала пишет в inventory и Vault: отказ после этого оставил бы
        # неприменённые изменения, и следующий запуск через туннель отказывал бы из-за них.
        for flags in (["--enable-standby-exit"], ["--update-components"], ["--raise-mtu"],
                      ["--skip-unreachable", "--enable-size-masking"], ["--enable-mobile", "--replace-exit"]):
            with self.subTest(flags=flags):
                argv = ["interactive_deploy.py", "--repo-root", str(self.root), "--resume", "--via-tunnel", *flags]
                with mock.patch.object(sys, "argv", argv), mock.patch("builtins.print"), mock.patch("sys.stderr"):
                    with self.assertRaises(SystemExit) as stop:
                        MODULE.main()
                error = str(stop.exception)
                self.assertIn("С ключом --via-tunnel выполняется только обычное применение", error)
                for flag in flags:
                    if flag != "--skip-unreachable":
                        self.assertIn(flag, error)
                self.assertNotIn("--skip-unreachable", error)
                self.assertIn("Ничего не изменено", error)
        self.assertEqual(sorted(item.name for item in self.root.iterdir()), ["production"],
                         "в каталоге проекта ничего не появилось")
        # Сами параметры запуска операцией не считаются.
        parser = MODULE.argparse.ArgumentParser()
        parser.add_argument("--resume", action="store_true")
        parser.add_argument("--via-tunnel", action="store_true")
        parser.add_argument("--no-address-check", action="store_true")
        parser.add_argument("--repo-root", type=Path, default=Path("."))
        parser.add_argument("--replace-exit", action="store_true")
        parser.add_argument("--skip-unreachable", action="store_true")
        # Вместе с публичным адресом EXIT может не отвечать ещё и другой сервер.
        plain = parser.parse_args(["--resume", "--via-tunnel", "--no-address-check", "--skip-unreachable",
                                   "--repo-root", "/x"])
        MODULE.refuse_operations_with_tunnel(parser, plain)
        with self.assertRaises(SystemExit):
            MODULE.refuse_operations_with_tunnel(parser, parser.parse_args(["--via-tunnel", "--replace-exit"]))

    def test_userspace_transit_engine_is_refused(self) -> None:
        # Его конфигурацию туннеля ведёт отдельная роль: отложения в ней нет.
        self.write({"awg3_transit_enabled": True})
        MODULE.TUNNEL_HOSTS["exit-managed"] = "10.77.0.1"
        args = mock.Mock(**{attribute: False for _flag, attribute in MODULE.DEFERRAL_BLOCKING_FLAGS})
        with mock.patch.object(MODULE.cascade_state, "applied_revision", return_value={"inventory": "aaa"}), \
                mock.patch.object(MODULE, "ssh_transition_pending", return_value=False):
            with self.assertRaises(SystemExit) as stop:
                MODULE.require_tunnel_allowed(args, False, self.hosts, {}, self.root, "aaa", self.production)
            self.assertIn("только с kernel-модулем AmneziaWG", str(stop.exception))
            self.write({"awg3_transit_enabled": False})
            MODULE.require_tunnel_allowed(args, False, self.hosts, {}, self.root, "aaa", self.production)

    def test_operator_is_told_when_the_tunnel_configuration_was_deferred(self) -> None:
        marker = self.root / "deferred"
        with mock.patch.object(MODULE, "TUNNEL_CONFIG_DEFERRED", marker):
            self.assertEqual(MODULE.tunnel_config_deferred_notice(), "", "отметки нет - сказать нечего")
            marker.write_text("", encoding="utf-8")
            self.assertEqual(MODULE.tunnel_config_deferred_notice(), "")
            marker.write_text("entry:awg3 entry:awg4\nexit:exit-managed\n", encoding="utf-8")
            notice = MODULE.tunnel_config_deferred_notice()
            self.assertIn("(на ENTRY: awg3, awg4; на EXIT: exit-managed)", notice)
            self.assertIn("не установлена", notice)
            self.assertIn("обычным kalimera-deploy --resume", notice)
            # Изменилась только сторона EXIT: об этом тоже сказано.
            marker.write_text("exit:exit-managed\n", encoding="utf-8")
            self.assertIn("(на EXIT: exit-managed)", MODULE.tunnel_config_deferred_notice())
            # Отметка прошлого запуска перед новым снимается.
            MODULE.forget_tunnel_config_deferral()
            self.assertFalse(marker.exists())
            MODULE.forget_tunnel_config_deferral()
        source = inspect.getsource(MODULE.run_installer)
        order = ["require_tunnel_allowed(", "write_tunnel_ssh_config(hosts_document)", "forget_tunnel_config_deferral()",
                 "keep_resting_tunnels_open()", "announce_tunnel_hosts()", "deferred_notice = tunnel_config_deferred_notice()"]
        positions = [source.index(item) for item in order]
        self.assertEqual(positions, sorted(positions))

    def test_resting_tunnel_is_kept_open_for_the_whole_run(self) -> None:
        # Проверки после применения идут уже без отметки deploy: туннель пути в
        # холодном резерве закрылся бы через три минуты.
        script = self.root / "kalimera-exit-path"
        script.write_text("#!/bin/sh\n", encoding="utf-8")
        with mock.patch.object(MODULE, "EXIT_PATH_SCRIPT", script), \
                mock.patch.object(MODULE, "TUNNEL_HOLD_REFRESH_SECONDS", 0.05), \
                mock.patch.object(MODULE, "open_resting_tunnels") as opened:
            MODULE.keep_resting_tunnels_open()
            deadline = time.time() + 5
            while opened.call_count < 3 and time.time() < deadline:
                time.sleep(0.05)
            self.assertGreaterEqual(opened.call_count, 3)
        with mock.patch.object(MODULE, "EXIT_PATH_SCRIPT", self.root / "absent"), \
                mock.patch.object(MODULE.threading, "Thread") as thread:
            MODULE.keep_resting_tunnels_open()
        thread.assert_not_called()

    def test_tunnel_run_is_allowed_only_when_it_cannot_touch_the_tunnel(self) -> None:
        self.assertIsNone(self.allowed({"inventory": "aaa"}))
        # Операции, которые меняют ключи, версии и состав серверов.
        for flag, attribute in MODULE.DEFERRAL_BLOCKING_FLAGS:
            with self.subTest(flag=flag):
                error = self.allowed({"inventory": "aaa"}, **{attribute: True})
                self.assertIn(flag, error)
                self.assertIn("Ничего не изменено", error)
        # Неприменённые изменения inventory: среди них могут быть ключи туннеля.
        self.assertIn("ещё не применены целиком", self.allowed({"inventory": "bbb"}))
        self.assertIn("ещё не применены целиком", self.allowed(None))
        self.assertIn("не завершён переход SSH", self.allowed({"inventory": "aaa"}, pending=True))
        self.assertIn("только на ENTRY", self.allowed({"inventory": "aaa"}, local=False))

    def test_tunnel_session_does_not_rewrite_the_saved_entry_address(self) -> None:
        # Сеанс через туннель приходит с адреса ENTRY внутри туннеля: в inventory он не попадает.
        hosts = {"all": {"children": {"exit": {"hosts": {"exit-managed": {
            "ansible_host": "198.51.100.20", "ansible_user": "kalimera", "ansible_port": 56777,
            "ansible_ssh_private_key_file": "/nonexistent", "security_automation_source_ipv4": "192.0.2.10"}}}}}}
        MODULE.TUNNEL_HOSTS["exit-managed"] = "10.77.0.1"
        with mock.patch.object(MODULE, "remote_observed_ssh_source_ipv4", return_value="10.77.0.2") as observed, \
                mock.patch.object(MODULE, "yaml_write") as written:
            self.assertFalse(MODULE.refresh_saved_automation_sources(hosts, self.root / "hosts.yml"))
        observed.assert_not_called()
        written.assert_not_called()
        self.assertEqual(hosts["all"]["children"]["exit"]["hosts"]["exit-managed"]["security_automation_source_ipv4"],
                         "192.0.2.10")

    def test_address_check_lives_only_inside_the_run_that_enabled_it(self) -> None:
        # Иначе запуск оставлял бы проверку включённой для всего, что вызвано после
        # него в том же процессе: функции установщика пошли бы по SSH сами.
        self.assertFalse(MODULE.ADDRESS_CHECK_ENABLED)

        def run() -> None:
            MODULE.ADDRESS_CHECK_ENABLED = True
            raise SystemExit("остановлен")

        with mock.patch.object(MODULE, "run_installer", side_effect=run), mock.patch.object(MODULE, "SESSION"):
            with self.assertRaises(SystemExit):
                MODULE.main()
        self.assertFalse(MODULE.ADDRESS_CHECK_ENABLED)
        # Включает её сам запуск - по своим ключам, выключает ключ --no-address-check.
        source = inspect.getsource(MODULE.run_installer)
        self.assertEqual(source.count("ADDRESS_CHECK_ENABLED = not args.no_address_check"), 1)

    def test_flag_needs_resume_and_is_known_to_the_gateway(self) -> None:
        with mock.patch.object(sys, "argv", ["interactive_deploy.py", "--repo-root", str(self.root), "--via-tunnel"]), \
                mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit) as stop:
                MODULE.main()
        self.assertEqual(stop.exception.code, 2)
        gateway = (ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        self.assertIn("            '--resume --via-tunnel') ;;", gateway)
        # Других сочетаний с этим ключом шлюз не знает: только --skip-unreachable.
        self.assertEqual([line.strip() for line in gateway.splitlines()
                          if "--via-tunnel" in line and not line.lstrip().startswith("#")],
                         ["'--resume --via-tunnel') ;;",
                          "'--resume --via-tunnel --skip-unreachable'|'--resume --skip-unreachable --via-tunnel') ;;"])


class TunnelGuardTests(unittest.TestCase):
    """Роли не меняют конфигурацию туннеля до EXIT, которым управляют через этот туннель."""

    def tasks(self, relative: str) -> dict:
        found: dict = {}

        def walk(items: list) -> None:
            for item in items:
                if isinstance(item, dict):
                    if "name" in item:
                        found[item["name"]] = item
                    for key in ("block", "rescue", "always"):
                        walk(item.get(key) or [])

        walk(yaml.safe_load((ROOT / relative).read_text(encoding="utf-8")))
        return found

    ENTRY_DEFERRAL = "Отложение: конфигурация туннеля до EXIT, управляемого через туннель"
    EXIT_DEFERRAL = "Отложение: конфигурация туннеля EXIT, управляемого через туннель"

    def test_tunnel_configuration_is_deferred_before_anything_of_it_is_installed(self) -> None:
        # Запуск не останавливается посреди применения: конфигурация туннеля просто
        # не устанавливается, файл на сервере остаётся прежним, и обычный запуск
        # увидит ту же разницу. Отложение стоит до копии и до установки.
        entry = self.tasks("roles/entry/tasks/manage_config.yml")
        names = list(entry)
        for later in ("Создание: ENTRY сервер - этап 8", "Резервное копирование: ENTRY сервер - этап 9",
                      "Установка: ENTRY сервер - этап 10"):
            self.assertLess(names.index("Определение: ENTRY сервер - этап 7"), names.index(self.ENTRY_DEFERRAL))
            self.assertLess(names.index(self.ENTRY_DEFERRAL), names.index(later))
        deferral = entry[self.ENTRY_DEFERRAL]
        self.assertIs(deferral["ansible.builtin.set_fact"]["entry_awg_requires_install"], False)
        self.assertEqual(deferral["when"][:2], ["entry_awg_requires_install | bool", "entry_awg_live_stat.stat.exists"])
        # Установка и перезапуск зависят от того же признака.
        self.assertEqual(entry["Установка: ENTRY сервер - этап 10"]["when"], "entry_awg_requires_install | bool")
        exit_role = self.tasks("roles/exit/tasks/main.yml")
        names = list(exit_role)
        self.assertLess(names.index("Настройка: EXIT сервер - этап 11"), names.index(self.EXIT_DEFERRAL))
        self.assertLess(names.index(self.EXIT_DEFERRAL), names.index("Подготовка: EXIT сервер - этап 12"))
        self.assertIs(exit_role[self.EXIT_DEFERRAL]["ansible.builtin.set_fact"]["exit_awg_requires_install"], False)
        self.assertEqual(exit_role[self.EXIT_DEFERRAL]["when"], [
            "exit_awg_requires_install | bool", "exit_awg_live_config.stat.exists",
            "inventory_hostname in (kalimera_tunnel_managed_hosts | default([]))"])
        self.assertEqual(exit_role["Установка: EXIT сервер - этап 14"]["when"], "exit_awg_requires_install | bool")
        # Остановки посреди применения больше нет ни на одной стороне.
        for tasks in (entry, exit_role):
            self.assertEqual([name for name in tasks if name.startswith("Остановка: конфигурация туннеля")], [])

    def test_entry_leaves_a_mark_for_the_operator_and_removes_it_when_applied(self) -> None:
        tasks = self.tasks("roles/entry/tasks/main.yml")
        names = list(tasks)
        mark = "Отметка: конфигурация туннеля отложена до запуска по публичному адресу EXIT"
        clear = "Снятие отметки отложенной конфигурации туннеля"
        self.assertLess(names.index("Безопасное применение: ENTRY сервер - этап 3"), names.index(mark))
        self.assertEqual(tasks[mark]["ansible.builtin.copy"]["dest"], "{{ entry_awg_deferred_marker }}")
        self.assertIn("map('regex_replace', '^', 'entry:')", tasks[mark]["ansible.builtin.copy"]["content"])
        self.assertIn("(entry_awg_deferred_interfaces | default([])) | length > 0", tasks[mark]["when"])
        self.assertEqual(tasks[clear]["ansible.builtin.file"]["state"], "absent")
        self.assertIn("(entry_awg_deferred_interfaces | default([])) | length == 0", tasks[clear]["when"])
        defaults = yaml.safe_load((ROOT / "roles" / "entry" / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(Path(defaults["entry_awg_deferred_marker"]), MODULE.TUNNEL_CONFIG_DEFERRED)
        # EXIT ставит свою отметку в тот же файл на ENTRY, пока условие отложения ещё верно.
        exit_defaults = yaml.safe_load((ROOT / "roles" / "exit" / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertEqual(exit_defaults["exit_awg_deferred_marker"], defaults["entry_awg_deferred_marker"])
        exit_role = self.tasks("roles/exit/tasks/main.yml")
        names = list(exit_role)
        exit_mark = "Отметка на ENTRY: конфигурация туннеля этого EXIT отложена"
        self.assertLess(names.index("Настройка: EXIT сервер - этап 11"), names.index(exit_mark))
        self.assertLess(names.index(exit_mark), names.index(self.EXIT_DEFERRAL))
        self.assertEqual(exit_role[exit_mark]["when"], exit_role[self.EXIT_DEFERRAL]["when"])
        self.assertEqual(exit_role[exit_mark]["delegate_to"], "{{ groups['entry'][0] }}")

    def test_entry_guard_names_only_the_interfaces_of_tunnel_managed_exits(self) -> None:
        entry = self.tasks("roles/entry/tasks/manage_config.yml")
        expression = entry[self.ENTRY_DEFERRAL]["when"][2]
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["intersect"] = lambda left, right: [item for item in left if item in right]

        def stops(interface: str, managed: list | None) -> bool:
            values = dict(entry_awg_config_item={"interface": interface}, entry_exit_interface="awg3",
                          entry_standby_exit_interface="awg4", groups={"exit": ["exit-managed", "exit-standby-managed"]})
            if managed is not None:
                values["kalimera_tunnel_managed_hosts"] = managed
            return environment.from_string("{{ " + expression + " }}").render(**values) == "True"

        self.assertTrue(stops("awg3", ["exit-managed"]))
        self.assertFalse(stops("awg4", ["exit-managed"]), "туннель до другого EXIT меняется как обычно")
        self.assertFalse(stops("awg0", ["exit-managed"]), "клиентский интерфейс меняется как обычно")
        self.assertTrue(stops("awg4", ["exit-standby-managed"]))
        self.assertFalse(stops("awg3", ["exit-standby-managed"]))
        self.assertFalse(stops("awg3", []))
        self.assertFalse(stops("awg3", None), "обычный запуск: защиты нет")


ANSIBLE = shutil.which("ansible") or next(
    (str(item) for item in [Path(sys.executable).with_name("ansible")] if item.is_file()), "")
ANSIBLE_PLAYBOOK = shutil.which("ansible-playbook") or next(
    (str(item) for item in [Path(sys.executable).with_name("ansible-playbook")] if item.is_file()), "")


def ansible_environment(work: Path, **extra: str) -> dict:
    values = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="False",
                  ANSIBLE_INVENTORY_UNPARSED_WARNING="False", ANSIBLE_RETRY_FILES_ENABLED="False",
                  ANSIBLE_HOME=str(work / "ansible-home"), ANSIBLE_LOCAL_TEMP=str(work / "ansible-tmp"),
                  ANSIBLE_REMOTE_TEMP=str(work / "ansible-tmp"), **extra)
    values.pop("ANSIBLE_CONFIG", None)
    return values


@unittest.skipUnless(ANSIBLE, "нужен ansible")
class AnsibleThroughTunnelTests(SshdCase):
    """Настоящий Ansible доходит до «EXIT» по адресу внутри туннеля при закрытом публичном адресе."""

    def setUp(self) -> None:
        super().setUp()
        self.addCleanup(MODULE.TUNNEL_HOSTS.clear)
        self.addCleanup(os.environ.pop, "ANSIBLE_SSH_ARGS", None)
        MODULE.TUNNEL_HOSTS.clear()
        # Ключ ENTRY без принудительной команды: Ansible нужна обычная оболочка.
        public = Path(f"{self.key}.pub").read_text(encoding="ascii").strip()
        self.authorized.write_text(f'from="127.0.0.1" {public}\n', encoding="utf-8")
        self.authorized.chmod(0o600)
        self.hosts = {"all": {"children": {"exit": {"hosts": {"exit-managed": {
            "ansible_host": PUBLIC, "ansible_user": self.user, "ansible_port": self.port,
            "ansible_ssh_private_key_file": str(self.key), "ansible_python_interpreter": sys.executable}}}}}}
        self.inventory = self.dir / "hosts.yml"
        self.inventory.write_text(yaml.safe_dump(self.hosts), encoding="utf-8")

    def ping(self) -> subprocess.CompletedProcess:
        # known_hosts стенда вместо файла пользователя: остальное - то, что задал установщик.
        arguments = os.environ.get("ANSIBLE_SSH_ARGS", "-o ControlMaster=auto -o ControlPersist=60s")
        environment = ansible_environment(
            self.dir, ANSIBLE_SSH_ARGS=f"{arguments} -o UserKnownHostsFile={self.known_hosts}",
            ANSIBLE_SSH_CONTROL_PATH_DIR=str(self.dir / "cp"), ANSIBLE_BECOME="False", ANSIBLE_TIMEOUT="15")
        return subprocess.run(
            [ANSIBLE, "-i", str(self.inventory), "exit-managed", "-m", "ansible.builtin.command", "-a",
             "sh -c 'set -- $SSH_CONNECTION; echo server=$3'"],
            capture_output=True, text=True, timeout=180, env=environment, cwd=self.dir, check=False)

    def test_run_reaches_the_server_through_the_tunnel_address(self) -> None:
        self.start(listen=(TUNNEL,))
        # Без настройки установщика Ansible идёт на публичный адрес и не доходит.
        result = self.ping()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("UNREACHABLE", result.stdout)
        # С настройкой --via-tunnel тот же inventory ведёт на адрес внутри туннеля.
        MODULE.TUNNEL_HOSTS["exit-managed"] = TUNNEL
        with mock.patch.object(MODULE, "TUNNEL_SSH_CONFIG", self.dir / "tunnel.ssh"):
            MODULE.write_tunnel_ssh_config(self.hosts)
        result = self.ping()
        self.assertEqual(result.returncode, 0, result.stdout[-1500:] + result.stderr[-500:])
        self.assertIn(f"server={TUNNEL}", result.stdout)
        self.assertEqual(yaml.safe_load(self.inventory.read_text(encoding="utf-8")), self.hosts, "inventory не тронут")

    def test_foreign_server_behind_the_tunnel_address_is_refused(self) -> None:
        self.start(listen=(TUNNEL,))
        other = self.dir / "other_key"
        subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True, timeout=60)
        public = " ".join(Path(f"{other}.pub").read_text(encoding="ascii").split()[:2])
        self.known_hosts.write_text(f"[{PUBLIC}]:{self.port} {public}\n", encoding="ascii")
        MODULE.TUNNEL_HOSTS["exit-managed"] = TUNNEL
        with mock.patch.object(MODULE, "TUNNEL_SSH_CONFIG", self.dir / "tunnel.ssh"):
            MODULE.write_tunnel_ssh_config(self.hosts)
        result = self.ping()
        self.assertNotEqual(result.returncode, 0)
        # Команда не выполнилась: ответа с адресом нет. Сам текст команды в выводе
        # бывает: Ansible с 2.19 печатает задачу рядом с ошибкой.
        self.assertIn("UNREACHABLE", result.stdout)
        self.assertNotRegex(result.stdout, r"server=[0-9]")


@unittest.skipUnless(ANSIBLE_PLAYBOOK and os.name != "nt", "нужен ansible-playbook")
class RoleExpressionsTests(unittest.TestCase):
    """Выражения ролей настоящим Ansible: адреса запасного пути и защита конфигурации туннеля.

    Обычный Jinja2 считает эти выражения иначе, чем Ansible (обратная косая черта
    в блочных строках, фильтры intersect и match), поэтому значения берутся из
    настоящих defaults/main.yml и настоящих условий задач.
    """

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)

    def play(self, hosts: dict, tasks: list, extra: dict | None = None) -> dict:
        inventory = {"all": {"children": {}}}
        for name, variables in hosts.items():
            group = variables.pop("group")
            inventory["all"]["children"].setdefault(group, {"hosts": {}})["hosts"][name] = {
                "ansible_connection": "local", "ansible_python_interpreter": sys.executable, **variables}
        (self.work / "hosts.yml").write_text(yaml.safe_dump(inventory), encoding="utf-8")
        out = self.work / "out"
        out.mkdir(exist_ok=True)
        # Роли без задач, но с настоящими defaults/main.yml: значения по умолчанию
        # получают то же старшинство, что в настоящем сценарии (ниже inventory).
        for name in ("security", "cascade_check"):
            target = self.work / "roles" / name
            (target / "defaults").mkdir(parents=True, exist_ok=True)
            (target / "meta").mkdir(exist_ok=True)
            (target / "meta" / "main.yml").write_text("---\ndependencies: []\n", encoding="utf-8")
            shutil.copy(ROOT / "roles" / name / "defaults" / "main.yml", target / "defaults" / "main.yml")
        book = [{"name": "Проверка", "hosts": "all", "gather_facts": False,
                 "roles": ["security", "cascade_check"], "tasks": tasks}]
        (self.work / "play.yml").write_text(yaml.safe_dump(book, allow_unicode=True, sort_keys=False), encoding="utf-8")
        arguments = ["-e", json.dumps(extra)] if extra else []
        result = subprocess.run(
            [ANSIBLE_PLAYBOOK, "-i", str(self.work / "hosts.yml"), str(self.work / "play.yml"),
             "-e", f"out={out}", *arguments],
            capture_output=True, text=True, timeout=300, cwd=self.work, check=False,
            env=ansible_environment(self.work, ANSIBLE_BECOME="False", ANSIBLE_ROLES_PATH=str(self.work / "roles")))
        self.log = result.stdout + result.stderr
        found = {item.stem: json.loads(item.read_text(encoding="utf-8")) for item in out.glob("*.json")}
        found["rc"] = result.returncode
        return found

    COMMON = {"security_interserver_peer_ipv4": "198.51.100.10", "security_cascade_report_source_ipv4": "198.51.100.10",
              "ssh_listen_port": 56777}

    def test_addresses_of_the_reserve_path_on_every_server(self) -> None:
        save = {"name": "Значения", "ansible.builtin.copy": {
            "dest": "{{ out }}/{{ inventory_hostname }}.json",
            "content": "{{ {'source': security_tunnel_management_source_ipv4, "
                       "'automation': security_automation_source_patterns, "
                       "'report': cascade_check_tunnel_source_ipv4, "
                       "'to_exit': cascade_check_exit_tunnel_host, "
                       "'to_standby': cascade_check_standby_tunnel_host} | to_json }}"}}
        hosts = {
            "entry-managed": {"group": "entry", "awg_node_role": "entry", "awg3_peer_tunnel_address": "10.77.0.1",
                              "entry_standby_exit_peer_tunnel_address": "10.78.0.1", "ansible_host": "127.0.0.1"},
            "exit-managed": {"group": "exit", "awg_node_role": "exit", "awg3_peer_tunnel_address": "10.77.0.2",
                             **self.COMMON},
            "exit-standby-managed": {"group": "exit", "awg_node_role": "exit", "awg3_peer_tunnel_address": "10.78.0.2",
                                     "security_tunnel_management_enabled": False, **self.COMMON},
            "front-managed": {"group": "front", "awg_node_role": "front", "awg3_peer_tunnel_address": "10.77.0.9"},
        }
        found = self.play(hosts, [save])
        self.assertEqual(found["rc"], 0, self.log[-2500:])
        self.assertEqual(found["exit-managed"], {
            "source": "10.77.0.2", "automation": "198.51.100.10,10.77.0.2", "report": "10.77.0.2",
            "to_exit": "", "to_standby": ""})
        # Выключатель на одном сервере: ни адреса в его ограничениях, ни пути к нему с ENTRY.
        self.assertEqual(found["exit-standby-managed"], {
            "source": "", "automation": "198.51.100.10", "report": "", "to_exit": "", "to_standby": ""})
        self.assertEqual((found["entry-managed"]["to_exit"], found["entry-managed"]["to_standby"]), ("10.77.0.1", ""))
        self.assertEqual((found["entry-managed"]["source"], found["entry-managed"]["report"]), ("", ""))
        self.assertEqual((found["front-managed"]["source"], found["front-managed"]["report"]), ("", ""))

    def test_wrong_tunnel_address_gives_no_path(self) -> None:
        save = {"name": "Значения", "ansible.builtin.copy": {
            "dest": "{{ out }}/{{ inventory_hostname }}.json",
            "content": "{{ {'source': security_tunnel_management_source_ipv4, "
                       "'automation': security_automation_source_patterns} | to_json }}"}}
        for address in ("", "10.77.0.2/32", "ENTRY", "10.77.0.2,0.0.0.0/0"):
            with self.subTest(address=address):
                found = self.play({"exit-managed": {"group": "exit", "awg_node_role": "exit",
                                                    "awg3_peer_tunnel_address": address, **self.COMMON}}, [save])
                self.assertEqual(found["rc"], 0, self.log[-2500:])
                self.assertEqual(found["exit-managed"], {"source": "", "automation": "198.51.100.10"})

    def guard_condition(self, relative: str, name: str) -> list:
        found: list = []

        def walk(items: list) -> None:
            for item in items:
                if isinstance(item, dict):
                    if item.get("name") == name:
                        found.append(item["when"])
                    for key in ("block", "rescue", "always"):
                        walk(item.get(key) or [])

        walk(yaml.safe_load((ROOT / relative).read_text(encoding="utf-8")))
        self.assertEqual(len(found), 1)
        return found[0]

    def role_task(self, relative: str, name: str) -> dict:
        found: list = []

        def walk(items: list) -> None:
            for item in items:
                if isinstance(item, dict):
                    if item.get("name") == name:
                        found.append(item)
                    for key in ("block", "rescue", "always"):
                        walk(item.get(key) or [])

        walk(yaml.safe_load((ROOT / relative).read_text(encoding="utf-8")))
        self.assertEqual(len(found), 1)
        return found[0]

    def test_marks_of_the_deferred_configuration_with_real_tasks(self) -> None:
        # Задачи взяты из ролей как есть: сначала ENTRY ставит или снимает свою
        # отметку, затем EXIT дописывает свою в тот же файл на ENTRY и откладывает установку.
        marker = self.work / "deferred"
        entry_tasks = [self.role_task("roles/entry/tasks/main.yml", name) for name in (
            "Отметка: конфигурация туннеля отложена до запуска по публичному адресу EXIT",
            "Снятие отметки отложенной конфигурации туннеля")]
        for task in entry_tasks:
            task["when"] = ["inventory_hostname in groups['entry']", *task["when"]]
            for module in ("ansible.builtin.copy", "ansible.builtin.file"):
                for key in ("owner", "group"):
                    task.get(module, {}).pop(key, None)
        exit_tasks = [self.role_task("roles/exit/tasks/main.yml", name) for name in (
            "Отметка на ENTRY: конфигурация туннеля этого EXIT отложена", TunnelGuardTests.EXIT_DEFERRAL)]
        for task in exit_tasks:
            task["when"] = ["inventory_hostname in groups['exit']", *task["when"]]
        save = {"name": "Итог", "ansible.builtin.copy": {
            "dest": "{{ out }}/{{ inventory_hostname }}.json",
            "content": "{{ {'install': exit_awg_requires_install | default('') | string} | to_json }}"}}

        def run(entry_deferred: list, managed: list) -> tuple[str, dict]:
            shutil.rmtree(self.work / "out", ignore_errors=True)
            hosts = {
                "entry-managed": {"group": "entry", "entry_manage_awg_configs": True,
                                  "entry_awg_deferred_interfaces": entry_deferred,
                                  "entry_awg_deferred_marker": str(marker)},
                "exit-managed": {"group": "exit", "exit_awg_requires_install": True,
                                 "exit_awg_live_config": {"stat": {"exists": True}},
                                 "exit_awg_deferred_marker": str(marker)},
                "exit-standby-managed": {"group": "exit", "exit_awg_requires_install": True,
                                         "exit_awg_live_config": {"stat": {"exists": True}},
                                         "exit_awg_deferred_marker": str(marker)},
            }
            # Как в настоящем запуске: задачи ENTRY идут раньше задач EXIT.
            found = self.play(hosts, [*copy.deepcopy(entry_tasks), *copy.deepcopy(exit_tasks), save],
                              {"kalimera_tunnel_managed_hosts": managed})
            self.assertEqual(found.pop("rc"), 0, self.log[-2500:])
            return (marker.read_text(encoding="utf-8") if marker.exists() else ""), found

        text, found = run(["awg3"], ["exit-managed"])
        self.assertEqual(text, "entry:awg3\nexit:exit-managed\n")
        self.assertEqual(found["exit-managed"], {"install": "False"}, "установка на этом EXIT отложена")
        self.assertEqual(found["exit-standby-managed"], {"install": "True"}, "второй EXIT управляется как обычно")
        with mock.patch.object(MODULE, "TUNNEL_CONFIG_DEFERRED", marker):
            self.assertIn("(на ENTRY: awg3; на EXIT: exit-managed)", MODULE.tunnel_config_deferred_notice())
        # Изменилась только сторона EXIT: прежняя отметка ENTRY снята, отметка EXIT есть.
        text, _found = run([], ["exit-managed"])
        self.assertEqual(text, "exit:exit-managed\n")
        # Обычный запуск: отметка снята, ничего не откладывается.
        text, found = run([], [])
        self.assertEqual(text, "")
        self.assertEqual(found["exit-managed"], {"install": "True"})

    def test_guards_of_the_tunnel_configuration_with_real_conditions(self) -> None:
        entry_when = self.guard_condition(
            "roles/entry/tasks/manage_config.yml", TunnelGuardTests.ENTRY_DEFERRAL)
        exit_when = self.guard_condition("roles/exit/tasks/main.yml", TunnelGuardTests.EXIT_DEFERRAL)
        tasks = [
            {"name": "ENTRY", "ansible.builtin.copy": {"dest": "{{ out }}/entry-{{ item }}.json", "content": "true"},
             "loop": ["awg0", "awg3", "awg4"], "when": entry_when,
             "vars": {"entry_awg_config_item": {"interface": "{{ item }}"}, "entry_awg_requires_install": True,
                      "entry_awg_live_stat": {"stat": {"exists": True}}, "entry_exit_interface": "awg3",
                      "entry_standby_exit_interface": "awg4"},
             "delegate_to": "localhost", "run_once": True},
            {"name": "EXIT", "ansible.builtin.copy": {"dest": "{{ out }}/exit-{{ inventory_hostname }}.json",
                                                    "content": "true"},
             "when": exit_when,
             "vars": {"exit_awg_requires_install": True, "exit_awg_live_config": {"stat": {"exists": True}}}},
        ]

        def stopped(managed: list | None) -> list[str]:
            shutil.rmtree(self.work / "out", ignore_errors=True)
            hosts = {"exit-managed": {"group": "exit"}, "exit-standby-managed": {"group": "exit"}}
            found = self.play(hosts, tasks, None if managed is None else {"kalimera_tunnel_managed_hosts": managed})
            self.assertEqual(found.pop("rc"), 0, self.log[-2500:])
            return sorted(found)

        self.assertEqual(stopped(None), [], "обычный запуск: защиты нет")
        self.assertEqual(stopped(["exit-managed"]), ["entry-awg3", "exit-exit-managed"])
        self.assertEqual(stopped(["exit-standby-managed"]), ["entry-awg4", "exit-exit-standby-managed"])
        self.assertEqual(stopped(["exit-managed", "exit-standby-managed"]),
                         ["entry-awg3", "entry-awg4", "exit-exit-managed", "exit-exit-standby-managed"])


class ServerSideTests(unittest.TestCase):
    """Что deploy ставит на EXIT, чтобы он принимал ENTRY из туннеля."""

    def test_switch_and_address_come_from_the_inventory(self) -> None:
        defaults = yaml.safe_load((SECURITY / "defaults" / "main.yml").read_text(encoding="utf-8"))
        self.assertIs(defaults["security_tunnel_management_enabled"], True)
        source = " ".join(defaults["security_tunnel_management_source_ipv4"].split())
        self.assertIn("awg_node_role | default('') == 'exit'", source)
        self.assertIn("security_tunnel_management_enabled | bool", source)
        self.assertIn("awg3_peer_tunnel_address", source)
        cascade_defaults = yaml.safe_load((CASCADE_ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
        # ENTRY читает выключатель у самого EXIT: путь должен быть разрешён на его стороне.
        self.assertIn("hostvars[groups['exit'][0]].security_tunnel_management_enabled",
                      cascade_defaults["cascade_check_exit_tunnel_host"])
        self.assertIn("hostvars[groups['exit'][1]].security_tunnel_management_enabled",
                      cascade_defaults["cascade_check_standby_tunnel_host"])

    def test_sshd_allows_the_report_user_from_both_addresses(self) -> None:
        environment = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
        environment.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
        environment.filters["ternary"] = lambda value, yes, no: yes if value else no
        template = environment.from_string((SECURITY / "templates" / "sshd-awg.conf.j2").read_text(encoding="utf-8"))
        values = dict(
            security_ssh_host_key_paths=["/etc/ssh/ssh_host_ed25519_key"], ssh_listen_port=56777, ansible_port=56777,
            security_allow_ssh_port_change=False, ssh_password_authentication=False,
            security_manage_admin_account=True, security_finalize_admin_access=True, security_admin_user="kalimera",
            ansible_user="kalimera", ssh_root_login="no", security_cascade_report_user="kalimera-report",
            security_cascade_report_source_ipv4="198.51.100.10", security_cascade_report_enabled=True,
        )

        def allow_users(**changes: object) -> str:
            try:
                text = template.render(**{**values, **changes})
            except jinja2.UndefinedError as error:
                self.skipTest(f"шаблону sshd нужны переменные, которых нет в тесте: {error}")
            return next(line for line in text.splitlines() if line.startswith("AllowUsers "))

        self.assertEqual(allow_users(security_tunnel_management_source_ipv4="10.77.0.2"),
                         "AllowUsers kalimera kalimera-report@198.51.100.10 kalimera-report@10.77.0.2")
        self.assertEqual(allow_users(security_tunnel_management_source_ipv4=""),
                         "AllowUsers kalimera kalimera-report@198.51.100.10")
        # Сценарии, где адреса туннеля нет вовсе (FRONT), рендерятся как раньше.
        self.assertEqual(allow_users(), "AllowUsers kalimera kalimera-report@198.51.100.10")

    def test_firewall_rule_is_bound_to_the_tunnel_and_to_the_entry_address_in_it(self) -> None:
        tasks = yaml.safe_load((SECURITY / "tasks" / "main.yml").read_text(encoding="utf-8"))
        by_name = {task["name"]: task for task in tasks if isinstance(task, dict) and "name" in task}
        rule = by_name["Разрешение управляющего SSH от ENTRY внутри межсерверного туннеля"]
        module = rule["community.general.ufw"]
        self.assertEqual((module["rule"], module["proto"], module["direction"]), ("allow", "tcp", "in"))
        self.assertEqual(module["interface"], "{{ exit_awg_interface }}")
        self.assertEqual(module["from_ip"], "{{ security_tunnel_management_source_ipv4 }}")
        self.assertEqual(rule["when"], ["awg_node_role == 'exit'", "security_tunnel_management_source_ipv4 | length > 0"])
        removal = by_name["Удаление правила управляющего SSH внутри туннеля при отключении"]
        self.assertIs(removal["community.general.ufw"]["delete"], True)
        self.assertIn("security_tunnel_management_source_ipv4 | length == 0", removal["when"])
        # Адрес входит в отпечаток политики UFW только там, где путь настроен: на
        # ENTRY и FRONT отпечаток прежний, и UFW из-за выпуска не пересобирается.
        fingerprint = " ".join(by_name["Расчёт отпечатка требуемой политики UFW"]["ansible.builtin.set_fact"][
            "security_ufw_policy_fingerprint"].split())
        self.assertIn("] + ([ 'tunnel-management', (security_tunnel_management_source_ipv4 | string) ] "
                      "if security_tunnel_management_source_ipv4 | length > 0 else [])", fingerprint)

    def test_keys_and_fail2ban_name_the_tunnel_address(self) -> None:
        tasks = (SECURITY / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertIn('from="{{ security_automation_source_patterns }}",no-agent-forwarding', tasks)
        self.assertNotIn('from="{{ security_automation_source_ipv4 }}"', tasks)
        for path in (SECURITY / "templates" / "fail2ban-sshd.local.j2",
                     ROOT / "roles" / "fail2ban" / "templates" / "fail2ban-sshd.local.j2"):
            with self.subTest(path=path.name):
                environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
                line = next(item for item in path.read_text(encoding="utf-8").splitlines()
                            if item.startswith("ignoreip"))
                render = environment.from_string(line).render
                self.assertEqual(render(security_automation_source_ipv4="198.51.100.10",
                                        security_tunnel_management_source_ipv4="10.77.0.2"),
                                 "ignoreip = 127.0.0.1/8 ::1 198.51.100.10 10.77.0.2")
                self.assertEqual(render(security_automation_source_ipv4="198.51.100.10"),
                                 "ignoreip = 127.0.0.1/8 ::1 198.51.100.10")

    def test_report_keys_are_accepted_from_the_tunnel_address_too(self) -> None:
        # То же выражение настоящим Ansible проверяет tests/check-ansible-filters.yml.
        tasks = yaml.safe_load((CASCADE_ROLE / "tasks" / "entry_keys.yml").read_text(encoding="utf-8"))
        expression = tasks[0]["vars"]["cascade_check_key_sources"]
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["string"] = str

        def sources(**values: str) -> str:
            return environment.from_string(expression).render(
                security_cascade_report_source_ipv4="198.51.100.10", **values).strip()

        self.assertEqual(sources(cascade_check_tunnel_source_ipv4="10.77.0.2"), "198.51.100.10,10.77.0.2")
        self.assertEqual(sources(cascade_check_tunnel_source_ipv4=""), "198.51.100.10")
        self.assertEqual(sources(), "198.51.100.10")

    def test_health_and_audit_expect_the_line_that_fail2ban_template_writes(self) -> None:
        # Иначе после deploy проверка «строгая политика Fail2Ban» не проходила бы на каждом EXIT.
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["quote"] = lambda value: shlex.quote(str(value))
        written = next(line for line in (SECURITY / "templates" / "fail2ban-sshd.local.j2").read_text(
            encoding="utf-8").splitlines() if line.startswith("ignoreip"))
        for relative in ("roles/health/templates/awg-health.sh.j2", "roles/operations/templates/server-audit.sh.j2"):
            source = (ROOT / relative).read_text(encoding="utf-8")
            start = source.index("grep -Fqx {{ ('ignoreip = ")
            expected = source[start:source.index(' "$jail"', start)]
            for values in ({"security_automation_source_ipv4": "198.51.100.10",
                            "security_tunnel_management_source_ipv4": "10.77.0.2"},
                           {"security_automation_source_ipv4": "198.51.100.10",
                            "security_tunnel_management_source_ipv4": ""},
                           {"security_automation_source_ipv4": "198.51.100.10"}):
                with self.subTest(relative=relative, values=values):
                    line = environment.from_string(written).render(**values)
                    command = environment.from_string(expected).render(**values)
                    self.assertEqual(shlex.split(command), ["grep", "-Fqx", line])

    def test_session_through_the_tunnel_does_not_replace_the_public_address(self) -> None:
        # Адрес ENTRY для ключа отчёта берётся из сеанса деплоя. Сеанс через туннель
        # показывает адрес ENTRY внутри туннеля: им нельзя заменить публичный.
        tasks = yaml.safe_load((CASCADE_ROLE / "tasks" / "report_source.yml").read_text(encoding="utf-8"))
        by_name = {task["name"]: task for task in tasks}
        expression = by_name["Адрес ENTRY для отчёта cascade-check"]["ansible.builtin.set_fact"][
            "security_cascade_report_source_ipv4"]
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["trim"] = lambda value: str(value).strip()

        def source(session: str, role: str = "exit", fixed: str = "", **saved: str) -> str:
            return environment.from_string(expression).render(
                hostvars={"entry-a": {"cascade_check_entry_source_ipv4": fixed}}, groups={"entry": ["entry-a"]},
                cascade_check_session_source=session, security_interserver_peer_ipv4="198.51.100.10",
                awg3_peer_tunnel_address="10.77.0.2", awg_node_role=role, **saved).strip()

        self.assertEqual(source("198.51.100.10"), "198.51.100.10")
        self.assertEqual(source("10.77.0.2"), "198.51.100.10")
        # ENTRY входит по SSH с другого адреса, чем тот, откуда идёт туннель: берётся
        # адрес его SSH, сохранённый в inventory при прошлых запусках.
        self.assertEqual(source("10.77.0.2", security_automation_source_ipv4="203.0.113.77"), "203.0.113.77")
        self.assertEqual(source("10.77.0.2", security_automation_source_ipv4=""), "198.51.100.10")
        self.assertEqual(source("203.0.113.7"), "203.0.113.7", "ENTRY за NAT: адрес сеанса, как раньше")
        self.assertEqual(source("10.77.0.2", role="front"), "10.77.0.2", "на FRONT туннеля нет")
        self.assertEqual(source("10.77.0.2", fixed="192.0.2.99"), "192.0.2.99", "адрес задан в inventory")


if __name__ == "__main__":
    unittest.main()
