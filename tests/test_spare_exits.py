"""Запас серверов EXIT: kalimera-deploy --spares и --replace-exit ... --from-spares.

Требование владельца: сервер на замену принимается заранее, дальше молчит, а замена
берёт его без вопросов. Вместо ssh - подставная программа в PATH: она отвечает так,
как ответил бы сервер, и записывает, что у неё спросили.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
from test_combined_flags import CombinedCase  # noqa: E402
from test_replace_exit import NEW, THIRD, ReplaceCase, ReplaceWithFallbackTransportTests, ThreeExitCase  # noqa: E402
from test_standby_exit import InstallerCase, deploy  # noqa: E402

SPARE = "203.0.113.61"
SECOND = "203.0.113.62"
GOOD = "system=ubuntu 24.04\nvirt=kvm\nroute=default via 203.0.113.1 dev eth0\nend=1\n"
FAKE_SSH = """#!/bin/sh
# Последнее слово - команда, перед ним - пользователь@сервер.
for word; do target=$command; command=$word; done
host=${target#*@}
echo "$target $command" >>"$FAKE_SSH_DIR/log"
[ ! -e "$FAKE_SSH_DIR/$host.down" ] || { echo "Permission denied (publickey)." >&2; exit 255; }
case "$command" in
    true) ;;
    'sudo -n true') [ ! -e "$FAKE_SSH_DIR/$host.password" ] || exit 1 ;;
    *os-release*) cat "$FAKE_SSH_DIR/$host.review" 2>/dev/null || cat "$FAKE_SSH_DIR/review" ;;
    *SSH_CONNECTION*) echo '1.2.3.4 50000 203.0.113.61 22' ;;
    *) echo "неизвестная команда: $command" >&2; exit 1 ;;
esac
"""


class SpareMixin:
    """Подставной ssh, маршрут и ответы на вопросы установщика."""

    def install_spares(self) -> None:
        self.state_root = self.home / ".local" / "share" / "awg-iac" / "production"
        self.state_root.mkdir(parents=True, exist_ok=True)
        self.remote = Path(self.tmp.name) / "remote"
        self.remote.mkdir()
        (self.remote / "review").write_text(GOOD, encoding="utf-8")
        ssh = self.remote / "ssh"
        ssh.write_text(FAKE_SSH, encoding="utf-8")
        ssh.chmod(0o755)
        real = deploy.require_command
        for target, name, value in (
            (deploy, "require_command", lambda name: str(ssh) if name == "ssh" else real(name)),
            (deploy, "require_public_endpoint", lambda *_arguments: None),
            (deploy, "resolve_single_public_ipv4", lambda value, _label: self.dns.get(value, value)),
            (deploy, "probe_tcp_route", lambda host, _port: self.route.get(host, dict(self.CLEAN_ROUTE))),
        ):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.dict(os.environ, {"FAKE_SSH_DIR": str(self.remote)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.dns: dict[str, str] = {}
        self.route: dict[str, dict] = {}
        self.marks = Path(self.tmp.name) / "selector"
        self.marks.mkdir()
        entry = deploy.load_yaml(self.entry_path)
        entry["entry_exit_path_mode_file"] = str(self.marks / "mode")
        deploy.yaml_write(self.entry_path, entry)

    def asked_of(self, host: str) -> list[str]:
        log = self.remote / "log"
        lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        return [line for line in lines if line.partition(" ")[0].endswith(f"@{host}")]

    def spares(self) -> list[str]:
        return [item["address"] for item in deploy.spare_exits(self.state_root)]

    def ready(self) -> str:
        return (self.marks / deploy.SPARES_MARK_NAME).read_text(encoding="ascii").strip()

    def store(self, *addresses: str, **fields: object) -> None:
        deploy.store_spare_exits(self.production, self.state_root, [
            {"address": address, "user": "root", "port": 22, "managed_port": 56777, "tls_name": "", "accepted": "-",
             "checked": "-", "problem": "", **fields} for address in addresses])

    def command(self, *words: str, answers: tuple = (), password: str = "initial-password", confirm: bool = False) -> str:
        """kalimera-deploy --spares ...; ответы - на вопросы по порядку, порты по умолчанию."""
        typed = iter(answers)
        output = io.StringIO()
        with mock.patch.object(deploy, "prompt", side_effect=lambda *_a, **_k: next(typed)), \
                mock.patch.object(deploy, "prompt_port", side_effect=lambda _label, default: default), \
                mock.patch.object(deploy, "prompt_bool", return_value=confirm), \
                mock.patch.object(deploy, "prompt_secret", return_value=password), \
                mock.patch.object(deploy, "ask_login_key", return_value=None), \
                mock.patch.object(deploy, "bootstrap_key", return_value="initial-password") as self.bootstrap, \
                mock.patch.object(deploy, "forget_ssh_host") as self.forgotten, contextlib.redirect_stdout(output):
            self.healthy = deploy.run_spares_command(self.production, self.state_root, list(words))
        return output.getvalue()


@unittest.skipUnless(os.name == "posix", "подставной ssh - программа sh")
class SpareTests(SpareMixin, InstallerCase):
    def setUp(self) -> None:
        super().setUp()
        self.install_spares()

    def files(self) -> dict:
        return {path: path.read_bytes() for path in self.production.rglob("*") if path.is_file()}

    def refused(self, *words: str, **options: object) -> str:
        before = self.files(), self.spares()
        with self.assertRaises(SystemExit) as stopped:
            self.command(*words, **options)
        self.assertEqual((self.files(), self.spares()), before)
        return str(stopped.exception)

    def test_accepted_server_waits_outside_the_inventory(self) -> None:
        before = self.files()
        text = self.command("add", answers=(SPARE, "root"))
        self.assertIn(f"{SPARE} принят в запас", text)
        self.assertEqual(self.files(), before)
        self.bootstrap.assert_called_once()
        (server,) = deploy.spare_exits(self.state_root)
        self.assertEqual((server["user"], server["port"], server["managed_port"], server["problem"]), ("root", 22, 56777, ""))
        self.assertNotIn("password", (self.state_root / deploy.SPARES_NAME).read_text(encoding="utf-8"))
        self.assertEqual((self.state_root / deploy.SPARES_NAME).stat().st_mode & 0o777, 0o600)
        # Переключателю путей видно только число готовых серверов.
        self.assertEqual(self.ready(), "1")
        asked = len(self.asked_of(SPARE))
        self.assertRegex(self.command(), rf"{SPARE}.*готов")
        self.assertEqual(len(self.asked_of(SPARE)), asked)

    def test_address_can_be_named_in_the_command(self) -> None:
        self.command("add", SPARE, answers=("root",), password="")
        self.assertEqual(self.spares(), [SPARE])
        self.bootstrap.assert_not_called()

    def test_unsuitable_server_is_not_accepted(self) -> None:
        for name, content, reason in (
            ("review", GOOD.replace("ubuntu 24.04", "debian 12"), "нужна Ubuntu 24.04, а на сервере debian 12"),
            ("review", GOOD.replace("kvm", "lxc"), "это контейнер (lxc)"),
            ("review", GOOD.replace("end=1", "used=/etc/awg\nend=1"), "система не чистая, есть /etc/awg"),
            ("review", GOOD.replace("route=default via 203.0.113.1 dev eth0", "route="), "нет маршрута IPv4"),
            ("review", "system=ubuntu 24.04\n", "проверка системы не выполнилась"),
            ("down", "", "сервер не принимает этот ключ для пользователя root"),
        ):
            with self.subTest(reason=reason):
                path = self.remote / f"{SPARE}.{name}"
                path.write_text(content, encoding="utf-8")
                self.assertIn(reason, self.refused("add", answers=(SPARE, "root")))
                path.unlink()
        (self.remote / f"{SPARE}.password").touch()
        self.assertIn("запас паролей не хранит", self.refused("add", answers=(SPARE, "ubuntu")))
        self.route[SPARE] = {"count": 40, "clean": 30, "slow": 8, "failed": 2, "rtt_ms": 60}
        self.assertIn("маршрут от ENTRY теряет пакеты: 10 из 40", self.refused("add", answers=(SPARE, "root")))
        self.assertFalse((self.marks / deploy.SPARES_MARK_NAME).exists())

    def test_address_where_volume_does_not_pass_is_not_accepted(self) -> None:
        with mock.patch.object(deploy, "ADDRESS_CHECK_ENABLED", True), \
                mock.patch.object(deploy, "ssh_volume_check", return_value=(16384, 0)):
            self.assertIn("объём не проходит", self.refused("add", answers=(SPARE, "root")))

    def test_server_of_the_cascade_is_not_a_spare(self) -> None:
        for address, who in ((deploy.load_yaml(self.entry_path)["security_interserver_peer_ipv4"], "основной EXIT"),
                             (deploy.load_yaml(self.exit_path)["security_interserver_peer_ipv4"], "ENTRY")):
            self.assertIn(f"уже в каскаде: {who}", self.refused("add", answers=(address, "root")))

    def test_server_that_joined_the_cascade_is_not_counted(self) -> None:
        # Его подключили третьим EXIT или заменой с введённым адресом: взять его уже нельзя.
        entry = deploy.load_yaml(self.entry_path)
        self.store(SPARE, SECOND)
        self.assertEqual(self.ready(), "2")
        deploy.yaml_write(self.entry_path, {**entry, "entry_third_exit_public_ipv4": SPARE})
        self.command("check")
        self.assertEqual((self.ready(), self.spares()), ("1", [SPARE, SECOND]))
        # После полного применения он уходит и из списка.
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            deploy.settle_spare_exits(self.production, self.state_root)
            deploy.settle_spare_exits(self.production, self.state_root)
        self.assertEqual((self.ready(), self.spares()), ("1", [SECOND]))
        self.assertEqual(output.getvalue(), f"Сервер {SPARE} теперь в каскаде и из запаса убран; осталось: 1.\n")

    def test_number_of_spares_is_limited(self) -> None:
        self.store("203.0.113.71", "203.0.113.72", "203.0.113.73")
        self.assertIn("сначала уберите лишний", self.refused("add", answers=(SPARE, "root")))

    def test_reinstalled_server_is_accepted_again(self) -> None:
        self.store(SPARE, SECOND, problem="сервер не ответил")
        self.command("add", answers=(SPARE, "root"), confirm=True)
        self.forgotten.assert_called_once()
        self.assertEqual({item["address"]: item["problem"] for item in deploy.spare_exits(self.state_root)},
                         {SECOND: "сервер не ответил", SPARE: ""})
        self.assertEqual(self.ready(), "1")

    def test_check_names_the_server_that_is_gone(self) -> None:
        self.store(SPARE, SECOND)
        self.command("check")
        self.assertTrue(self.healthy)
        (self.remote / f"{SPARE}.down").touch()
        text = self.command("check")
        self.assertFalse(self.healthy)
        self.assertIn(f"{SPARE}: вход по управляющему ключу не проходит", text)
        self.assertIn(f"{SECOND}: готов, маршрут чистый", text)
        self.assertEqual(self.ready(), "1")
        self.assertRegex(self.command("list"), rf"{SPARE}.*не годится")

    def test_check_does_not_bring_back_a_server_taken_meanwhile(self) -> None:
        self.store(SPARE, SECOND)
        real = deploy.spare_exit_problem

        def slow(server: dict, *rest: object) -> tuple:
            if server["address"] == SPARE:
                self.store(SECOND)
            return real(server, *rest)

        with mock.patch.object(deploy, "spare_exit_problem", slow):
            self.command("check")
        self.assertEqual(self.spares(), [SECOND])

    def test_server_is_removed_by_its_address(self) -> None:
        self.store(SPARE)
        self.assertIn("в запасе нет", self.refused("remove", SECOND))
        self.command("remove", SPARE)
        self.assertEqual((self.spares(), self.ready()), ([], "0"))
        self.assertIn("запас пуст", self.command())
        self.assertEqual(self.asked_of(SPARE), [])

    def test_damaged_list_is_read_as_far_as_possible(self) -> None:
        path = self.state_root / deploy.SPARES_NAME
        for text, expected in (("{", []), ('{"servers": 5}', []), (json.dumps({"servers": [
            {"address": "x"}, 7, {"address": SPARE, "user": "root", "port": "22", "managed_port": 56777}]}), [SPARE])):
            path.write_text(text, encoding="utf-8")
            self.assertEqual(self.spares(), expected)

    def test_review_command_works_in_a_plain_shell(self) -> None:
        for shell in ("sh", "bash"):
            result = subprocess.run([shell, "-c", deploy.SPARE_REVIEW_COMMAND], capture_output=True, text=True, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ""))
            self.assertRegex(result.stdout, r"\Asystem=\S+ \S*\nvirt=\S*\nroute=.*\n(used=.*\n)*end=1\n\Z")
        self.assertEqual(deploy.spare_review_problem(GOOD), "")


class FromSparesMixin(SpareMixin):
    def take(self, target: str = "third", flag: bool = True, answers: tuple = (), decisions: tuple = ()) -> str:
        """Замена; любой лишний вопрос - ошибка."""
        typed, confirmed = iter(answers), iter(decisions)
        output = io.StringIO()
        with mock.patch.object(deploy, "prompt", side_effect=lambda label, *_a, **_k: self.next(typed, label)), \
                mock.patch.object(deploy, "prompt_port", side_effect=lambda _label, default: default), \
                mock.patch.object(deploy, "prompt_bool", side_effect=lambda label, *_a: self.next(confirmed, label)), \
                mock.patch.object(deploy, "prompt_secret", side_effect=lambda label: self.next(typed, label)), \
                mock.patch.object(deploy, "bootstrap_key", return_value=""), \
                mock.patch.object(deploy, "unreachable_servers", return_value=[]), \
                mock.patch.object(deploy, "forget_ssh_host"), contextlib.redirect_stdout(output):
            deploy.replace_exit(self.production, self.vault_password, target, self.state_root, "", False, flag)
        return output.getvalue()

    def next(self, values: object, label: str) -> object:
        try:
            return next(values)
        except StopIteration:
            raise AssertionError(f"лишний вопрос: {label}") from None


@unittest.skipUnless(os.name == "posix", "подставной ssh - программа sh")
class ReplaceFromSparesTests(FromSparesMixin, ThreeExitCase):
    def setUp(self) -> None:
        super().setUp()
        self.install_spares()

    def third(self) -> dict:
        return self.exit_host(deploy.THIRD_EXIT_HOST)

    def test_spare_takes_the_place_without_a_question(self) -> None:
        self.store(SPARE, SECOND)
        text = self.take()
        server = self.third()
        self.assertEqual((server["ansible_host"], server["ansible_user"], server["ansible_port"], server["ssh_listen_port"]),
                         (SPARE, "root", 22, 56777))
        self.assertEqual(server["security_automation_source_ipv4"], "1.2.3.4")
        self.assertEqual(deploy.load_yaml(self.entry_path)["entry_third_exit_public_ipv4"], SPARE)
        self.assertEqual((self.spares(), self.ready()), ([SECOND], "1"))
        self.assertIn("взят из запаса; осталось: 1", text)
        self.assertEqual(deploy.pending_replacement(self.state_root)["slot"], "third")

    def test_unsuitable_spare_is_passed_over(self) -> None:
        self.store(SPARE, SECOND)
        (self.remote / f"{SPARE}.down").touch()
        self.take()
        self.assertEqual(self.third()["ansible_host"], SECOND)
        self.assertEqual(self.spares(), [SPARE])

    def test_nothing_changes_without_a_suitable_spare(self) -> None:
        before = self.snapshot()
        with self.assertRaisesRegex(SystemExit, "В запасе нет серверов"):
            self.take()
        self.store(SPARE)
        (self.remote / f"{SPARE}.down").touch()
        with self.assertRaisesRegex(SystemExit, "Ни один сервер запаса проверку не прошёл"):
            self.take()
        self.assertEqual((self.snapshot(), self.spares()), (before, [SPARE]))

    def test_server_already_in_the_cascade_is_not_taken(self) -> None:
        self.store(THIRD)
        with self.assertRaisesRegex(SystemExit, "В запасе нет серверов"):
            self.take("standby")

    def test_exit_that_carries_the_traffic_is_still_protected(self) -> None:
        self.store(SPARE)
        self.path_state("awg5")
        with self.assertRaisesRegex(SystemExit, "Зарубежный трафик сейчас идёт через третий EXIT"):
            self.take()
        self.assertEqual(self.spares(), [SPARE])

    def test_usual_replacement_offers_the_spare(self) -> None:
        self.store(SPARE)
        self.take(flag=False, decisions=(True, True))
        self.assertEqual(self.third()["ansible_host"], SPARE)

    def test_owner_can_name_another_server(self) -> None:
        self.store(SPARE)
        self.take(flag=False, answers=(NEW, "root", "initial-password"), decisions=(True, False))
        self.assertEqual((self.third()["ansible_host"], self.spares()), (NEW, [SPARE]))

    def test_another_server_is_asked_when_the_offered_spare_is_gone(self) -> None:
        self.store(SPARE)
        (self.remote / f"{SPARE}.down").touch()
        text = self.take(flag=False, answers=(NEW, "root", "initial-password"), decisions=(True, True))
        self.assertIn("назовите другой", text)
        self.assertEqual((self.third()["ansible_host"], self.spares()), (NEW, [SPARE]))


@unittest.skipUnless(os.name == "posix", "подставной ssh - программа sh")
class FallbackNameTests(FromSparesMixin, ReplaceWithFallbackTransportTests):
    """Запасной транспорт: имя сервера запаса своё либо его переводит ключ API."""

    def setUp(self) -> None:
        super().setUp()
        self.install_spares()

    def test_own_name_of_the_spare_is_used(self) -> None:
        name = "qx-7rt2p.example.com"
        self.dns[name] = SPARE
        self.store(SPARE, tls_name=name)
        self.take("primary")
        self.assertEqual(self.primary()["transit_tls_server_name"], name)

    def test_own_name_that_points_elsewhere_makes_the_spare_unsuitable(self) -> None:
        name = "qx-7rt2p.example.com"
        self.dns[name] = NEW
        self.store(SPARE, tls_name=name)
        with self.assertRaisesRegex(SystemExit, "Ни один сервер запаса"):
            self.take("primary")

    def test_present_name_moves_by_the_dns_key(self) -> None:
        self.store(SPARE)
        with mock.patch.object(deploy, "dns_api_status", return_value={"provider": "cloudflare"}), \
                mock.patch.object(deploy, "dns_point", return_value=True) as point:
            self.take("primary")
        self.assertEqual(point.call_args.args[2:4], ("st-4k7m2x.example.com", SPARE))
        self.assertEqual(self.primary()["transit_tls_server_name"], "st-4k7m2x.example.com")

    def test_name_is_asked_when_nobody_can_move_it(self) -> None:
        self.dns["st-4k7m2x.example.com"] = SPARE
        self.store(SPARE)
        self.take("primary", answers=("st-4k7m2x.example.com",))
        self.assertEqual(self.primary()["ansible_host"], SPARE)


# Проверки базового класса уже идут в test_replace_exit.
for _name in [name for name in dir(ReplaceWithFallbackTransportTests) if name.startswith("test_")]:
    setattr(FallbackNameTests, _name, None)
del ReplaceWithFallbackTransportTests, ThreeExitCase, ReplaceCase, InstallerCase


class CommandLineTests(CombinedCase):
    """Точка входа: команда идёт одна и серверов каскада не касается."""

    def test_list_and_refusals(self) -> None:
        output = self.run_deploy("--spares", resume=False)
        self.assertIsNone(self.stopped, self.errors)
        self.assertIn("запас пуст", output)
        self.assertEqual(self.ansible.call_count, 0)
        for flags in (("--spares", "check", "--resume"), ("--spares", "--domains"), ("--spares", "remove"),
                      ("--spares", "take"), ("--resume", "--from-spares")):
            with self.subTest(flags=flags):
                self.run_deploy(*flags, resume=False)
                self.assertEqual(self.stopped.code, 2)
                self.assert_nothing_changed()

    def test_change_waits_for_the_deploy(self) -> None:
        with mock.patch.object(deploy.SESSION, "acquire", return_value="Сейчас идёт kalimera-deploy") as acquire:
            self.run_deploy("--spares", "check", resume=False)
            self.assertIsNone(self.stopped, self.errors)
            acquire.assert_not_called()
            self.run_deploy("--spares", "remove", SPARE, resume=False)
            self.assertIn("Сейчас идёт kalimera-deploy", str(self.stopped))


if __name__ == "__main__":
    unittest.main()
