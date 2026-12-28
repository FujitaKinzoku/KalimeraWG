"""Несколько функций каскада одним запуском kalimera-deploy --resume.

Требование владельца: команды --enable-... и --disable-... можно указывать
вместе, и на все изменения уходит один deploy. Проверяется весь запуск main() с
временным production inventory и настоящим Ansible Vault; обращения к серверам
и сам ansible-playbook подменены. Ответы владельца подаются через input и
getpass, и перед каждым вопросом inventory сверяется с исходным: до последнего
ответа в нём не должен измениться ни один байт.

Шлюз команд администратора рендерится и запускается в bash, как в
tests/test_audit_hardening.py.
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_audit_hardening import BASH, GATEWAY, render
from test_standby_exit import PROFILE, InstallerCase, deploy, read_vault

ROOT = Path(__file__).parents[1]
STANDBY = "exit-standby-managed"
# Ответы о резервном EXIT: адрес, пользователь SSH, текущий и новый порт SSH.
STANDBY_ANSWERS = ["203.0.113.7", "root", "22", "56777"]
STOPPED = "Запуск остановлен до записи"
# Шаги main() вокруг deploy, которые обращаются к серверам или к состоянию
# контроллера вне inventory.
MAIN_STEPS = (
    "migrate_production_inventory",
    "drop_stale_xray_override",
    "ensure_mobile_awg3_vault_material",
    "adopt_inventory_clients",
    "show_front_deploy_state",
    "ensure_runtime_secret_material",
    "ensure_admin_account_material",
    "update_saved_client_configs_cps",
    "update_saved_client_configs_signature",
    "update_saved_client_configs_mtu",
    "verify_saved_inventory_access",
    "refresh_saved_automation_sources",
    "start_deploy_progress",
    "finish_deploy_progress",
    "cleanup_deployment",
    "finish_initial_clients",
    "seal_local_controller_state",
    "run_controller_backup",
    "show_deployment_summary",
)
# Команды и режимы, которые по-прежнему выполняются отдельным запуском.
SEPARATE_RUNS = (
    ("--replace-exit",),
    ("--enable-front",),
    ("--replace-front",),
    ("--restore-front",),
    ("--entry-move",),
    ("--entry-move-check",),
    ("--commit-front-replacement",),
    ("--rollback-front-replacement",),
    ("--update-components",),
    ("--update-amneziawg",),
    ("--update-xray",),
    ("--update-sing-box",),
    ("--rotate-front-disguise",),
    ("--enable-mobile",),
    ("--summary",),
    ("--terminal-only",),
    ("--restore-entry", "/nonexistent/controller.kbk"),
    ("--controller-backup",),
    ("--cascade-reboot",),
    ("--maintenance-show",),
)


class CombinedCase(InstallerCase):
    """Каскад из InstallerCase там, где его ищет main(): в репозитории и в домашнем каталоге."""

    def setUp(self) -> None:
        super().setUp()
        self.repo = self.root / "repo"
        (self.repo / "inventory").mkdir(parents=True)
        production = self.repo / "inventory" / "production"
        self.production.rename(production)
        self.production = production
        group_vars = production / "group_vars"
        self.hosts_path = production / "hosts.yml"
        self.all_path = group_vars / "all" / "main.yml"
        self.vault_path = group_vars / "all" / "vault.yml"
        self.entry_path = group_vars / "entry.yml"
        self.exit_path = group_vars / "exit.yml"
        self.front_path = group_vars / "front.yml"
        password = self.home / ".config" / "awg-iac" / "production-vault.pass"
        password.parent.mkdir(parents=True)
        password.write_bytes(self.vault_password.read_bytes())
        self.vault_password = password
        self.state_root = self.home / ".local" / "share" / "awg-iac" / "production"
        all_vars = deploy.load_yaml(self.all_path)
        all_vars["security_require_admin_authorized_key"] = True
        deploy.yaml_write(self.all_path, all_vars)
        # Профиль канала на стороне EXIT: его меняют маскировка размеров и вид I1.
        exit_vars = deploy.load_yaml(self.exit_path)
        exit_vars["exit_awg_obfuscation"] = dict(PROFILE)
        deploy.yaml_write(self.exit_path, exit_vars)
        self.addresses: dict[str, str] = {}
        # Адрес ENTRY, каким его видят серверы: общий либо по адресу сервера.
        self.observed: object = "192.0.2.10"
        # Сценарии Ansible, которые в этом запуске завершаются ошибкой.
        self.failing: tuple[str, ...] = ()
        self.bootstrap_result: object = None
        self.forgotten: list[tuple] = []

    def snapshot(self) -> dict[str, bytes]:
        return {
            str(path.relative_to(self.production)): path.read_bytes()
            for path in sorted(self.production.rglob("*"))
            if path.is_file()
        }

    def run_deploy(
        self,
        *flags: str,
        answers: tuple[str, ...] | list[str] = (),
        hidden: tuple[str, ...] | list[str] = (),
        interrupt_at: str | None = None,
        terminal: bool = True,
        resume: bool = True,
    ) -> str:
        """Запустить main() с названными командами; вернуть всё, что напечатано."""
        self.before = self.snapshot()
        self.events: list[tuple[str, str]] = []
        self.untouched: list[bool] = []
        self.stopped: BaseException | None = None
        typed, secret = iter(answers), iter(hidden)
        out, errors = io.StringIO(), io.StringIO()

        def note(kind: str, text: str) -> None:
            self.events.append((kind, text))
            self.untouched.append(self.snapshot() == self.before)

        def ask(text: object = "") -> str:
            note("вопрос", str(text))
            if interrupt_at is not None and interrupt_at in str(text):
                raise KeyboardInterrupt
            return next(typed)

        def ask_hidden(text: object = "") -> str:
            note("вопрос", str(text))
            return next(secret)

        def bootstrap(_host, _user, _port, password, _key, _label) -> str:
            note("ключ", "установка ключа на новый сервер")
            if isinstance(self.bootstrap_result, BaseException):
                raise self.bootstrap_result
            return str(self.bootstrap_result or password)

        def ansible(_repo, _hosts, _vault, playbook, *_rest) -> None:
            self.events.append(("deploy", playbook))
            self.deploy_started.append(len(out.getvalue()))
            if playbook in self.failing:
                raise SystemExit("Шаг deploy завершился с ошибкой")

        def forget(*arguments: object) -> None:
            self.forgotten.append(arguments)
            note("known_hosts", "удаление записей сервера")

        self.deploy_started: list[int] = []
        argv = ["deploy", "--repo-root", str(self.repo), *(["--resume"] if resume else []), *flags]
        with contextlib.ExitStack() as stack:
            for name in MAIN_STEPS:
                stack.enter_context(mock.patch.object(deploy, name))
            enter = stack.enter_context
            enter(mock.patch.object(deploy, "recover_saved_admin_access", return_value=[]))
            enter(mock.patch.object(deploy, "complete_ssh_transition", return_value=False))
            enter(mock.patch.object(deploy, "sing_box_update_notice", return_value=""))
            self.ansible = enter(mock.patch.object(deploy, "ansible", side_effect=ansible))
            enter(mock.patch.object(deploy.atexit, "register"))
            enter(mock.patch.object(deploy.atexit, "unregister"))
            enter(mock.patch.object(deploy.signal, "signal"))
            enter(mock.patch.object(deploy, "stdin_is_terminal", return_value=terminal))
            enter(mock.patch.object(deploy, "require_public_endpoint"))
            enter(mock.patch.object(
                deploy, "resolve_single_public_ipv4",
                side_effect=lambda value, _label: self.addresses.get(value, value),
            ))
            self.bootstrap = enter(mock.patch.object(deploy, "bootstrap_key", side_effect=bootstrap))
            # Проверка адреса объёмом идёт по SSH на настоящий сервер; сама она
            # проверена на настоящем sshd в tests/test_tunnel_management.py.
            self.volume = enter(mock.patch.object(
                deploy, "ssh_volume_check", return_value=(deploy.ADDRESS_CHECK_BYTES, deploy.ADDRESS_CHECK_BYTES)))
            enter(mock.patch.object(
                deploy, "remote_observed_ssh_source_ipv4",
                side_effect=lambda host, *_rest: (
                    self.observed.get(host, "") if isinstance(self.observed, dict) else self.observed
                ),
            ))
            enter(mock.patch.object(
                deploy, "probe_tcp_route",
                return_value={"count": 100, "clean": 100, "slow": 0, "failed": 0, "rtt_ms": 90},
            ))
            enter(mock.patch.object(deploy, "probe_socks5_proxy", return_value="198.51.100.77"))
            enter(mock.patch.object(deploy, "forget_ssh_host", side_effect=forget))
            enter(mock.patch("builtins.input", side_effect=ask))
            enter(mock.patch.object(deploy.getpass, "getpass", side_effect=ask_hidden))
            enter(mock.patch.object(sys, "argv", argv))
            enter(contextlib.redirect_stdout(out))
            enter(contextlib.redirect_stderr(errors))
            try:
                deploy.main()
            except (SystemExit, KeyboardInterrupt) as stopped:
                self.stopped = stopped
        self.errors = errors.getvalue()
        return out.getvalue()

    def site_runs(self) -> int:
        return sum(1 for call in self.ansible.call_args_list if call.args[3] == "playbooks/site.yml")

    def questions(self) -> list[str]:
        return [text for kind, text in self.events if kind == "вопрос"]

    def exit_hosts(self) -> dict:
        return deploy.load_yaml(self.hosts_path)["all"]["children"]["exit"]["hosts"]

    def assert_nothing_changed(self) -> None:
        self.assertEqual(self.snapshot(), self.before)
        self.assertEqual(self.site_runs(), 0)
        self.assertEqual(list(self.state_root.glob("feature-switches-*")), [])
        self.assertIsNone(deploy.STAGED_RUN)

    def add_standby(self) -> None:
        """Подключить резервный EXIT отдельной командой, как до общего запуска."""
        self.assertTrue(self.enable(address="203.0.113.7"))

    def add_transport(self) -> None:
        answers = deploy.TransitTlsAnswers(
            443, {"exit-managed": "st-4k7m2x.example.com", STANDBY: "lm-9vu8g1.example.com"}
        )
        with mock.patch("builtins.print"):
            self.assertTrue(deploy.enable_fallback_transport(self.production, self.vault_password, answers))


class OneDeployTests(CombinedCase):
    def test_two_features_take_one_deploy_and_both_reach_the_inventory(self) -> None:
        text = self.run_deploy("--enable-exit-warp", "--enable-dns-via-exit", answers=["y"])
        self.assertIsNone(self.stopped)
        all_vars = deploy.load_yaml(self.all_path)
        self.assertIs(all_vars[deploy.EXIT_WARP_KEY], True)
        self.assertIs(all_vars["entry_dns_default_via_exit"], True)
        self.assertEqual(self.site_runs(), 1)
        self.assertEqual(len(self.questions()), 1)
        self.assertIn(deploy.EXIT_WARP_QUESTION, self.questions()[0])
        # Условия WARP показаны и в общем запуске.
        self.assertIn("Лицензия WARP личная.", text)

    def test_list_before_the_deploy_names_features_and_not_flags(self) -> None:
        text = self.run_deploy("--enable-exit-warp", "--enable-dns-via-exit", answers=["y"])
        line = (
            "Будет включено: зарубежный DNS через резолвер EXIT, выход через WARP. "
            "Все изменения применит один deploy."
        )
        self.assertIn(line, text)
        self.assertLess(text.index(line), self.deploy_started[0])
        self.assertNotIn("--enable-", text[text.index("Будет включено"):self.deploy_started[0]])
        # Сообщения функций об изменении inventory идут после записи, перед списком.
        for note in (
            "Production inventory обновлён: зарубежные имена будет разрешать резолвер EXIT",
            "Production inventory обновлён: выход через WARP включён",
        ):
            self.assertLess(text.index(note), text.index(line))
            self.assertGreater(text.index(note), text.index(deploy.EXIT_WARP_NOTICE[0]))

    def test_every_feature_gets_its_own_message_after_the_deploy(self) -> None:
        text = self.run_deploy("--enable-exit-warp", "--enable-dns-via-exit", answers=["y"])
        for message in (
            "Зарубежные имена разрешает резолвер EXIT внутри туннеля, каскад проверен.",
            "Выход через WARP установлен, каскад проверен.",
        ):
            self.assertGreaterEqual(text.index(message), self.deploy_started[-1])
        self.assertNotIn("Существующая конфигурация повторно применена", text)

    def test_every_question_has_a_heading_with_the_feature_name(self) -> None:
        text = self.run_deploy(
            "--enable-exit-warp", "--enable-dns-via-exit", "--disable-ru-proxy", answers=["y"]
        )
        self.assertIn("Функций в этом запуске: 3.", text)
        headings = [
            "1 из 3 · включение: зарубежный DNS через резолвер EXIT",
            "2 из 3 · включение: выход через WARP",
            "3 из 3 · выключение: RU-прокси",
        ]
        positions = [text.index(heading) for heading in headings]
        self.assertEqual(positions, sorted(positions))
        self.assertLess(positions[1], text.index(deploy.EXIT_WARP_NOTICE[0]))
        self.assertLess(text.index(deploy.EXIT_WARP_NOTICE[0]), positions[2])

    def test_three_features_with_the_standby_exit_named_last(self) -> None:
        # Порядок в командной строке любой: резервный EXIT применяется раньше
        # функций, которым он нужен.
        text = self.run_deploy(
            "--enable-reverse-probe", "--enable-loss-switch", "--enable-standby-exit",
            answers=STANDBY_ANSWERS, hidden=["initial-password"],
        )
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(list(self.exit_hosts()), ["exit-managed", STANDBY])
        # Адрес нового сервера проверен объёмом: один раз, под той учётной записью, что назвал владелец.
        self.assertEqual([call.args[:3] for call in self.volume.call_args_list], [("203.0.113.7", "root", 22)])
        self.assertFalse(deploy.ADDRESS_CHECK_ENABLED, "после запуска проверка снова выключена")
        entry = deploy.load_yaml(self.entry_path)
        self.assertIs(entry["entry_standby_exit_enabled"], True)
        self.assertIs(entry[deploy.LOSS_SWITCH_KEY], True)
        self.assertIs(deploy.load_yaml(self.all_path)[deploy.REVERSE_PROBE_KEY], True)
        self.assertEqual(self.site_runs(), 1)
        self.assertIn(
            "Будет включено: резервный EXIT, уход с теряющего пути, обратная проверка.", text
        )
        for message in (
            "Резервный EXIT подключён, каскад проверен.",
            "Уход с теряющего пути включён, каскад проверен.",
            "Обратная проверка включена, каскад проверен.",
        ):
            self.assertGreaterEqual(text.index(message), self.deploy_started[-1])

    def test_features_already_in_the_wanted_state_are_named_and_the_deploy_still_runs(self) -> None:
        text = self.run_deploy("--disable-exit-warp", "--disable-dns-via-exit")
        self.assertIsNone(self.stopped)
        self.assertIn("Выход через WARP уже выключен.", text)
        self.assertIn("Изменений нет: названные функции уже в нужном состоянии.", text)
        self.assertEqual(self.site_runs(), 1)
        text = self.run_deploy("--disable-exit-warp", "--enable-dns-via-exit")
        self.assertIn(
            "Будет включено: зарубежный DNS через резолвер EXIT. Уже в нужном состоянии: "
            "выход через WARP.",
            text,
        )

    def test_proxy_and_telegram_are_asked_first_and_written_together(self) -> None:
        token = "123456789:" + "A" * 35
        with mock.patch.object(deploy, "prompt_telegram_credentials", return_value=(token, "-100123456")):
            text = self.run_deploy(
                "--enable-telegram", "--enable-ru-proxy",
                answers=["proxy.example.net", "1080", "", "1"], hidden=["user", "secret"],
            )
        self.assertIsNone(self.stopped, self.stopped)
        entry = deploy.load_yaml(self.entry_path)
        self.assertIs(entry["entry_ru_proxy_enabled"], True)
        self.assertEqual(entry["entry_proxy_server"], "proxy.example.net")
        self.assertEqual(entry["entry_ru_proxy_scope"], "selected")
        self.assertIs(deploy.load_yaml(self.all_path)["awg_telegram_monitor_enabled"], True)
        vault = read_vault(self.vault_path)
        self.assertEqual(vault["vault_proxy_password"], "secret")
        self.assertEqual(vault["vault_telegram_bot_token"], token)
        self.assertEqual(self.site_runs(), 1)
        # Telegram идёт раньше прокси: автонастройка SOAX, включённая в том же
        # запуске, спрашивает о сообщениях про баланс, только когда они уже включены.
        self.assertIn("Будет включено: Telegram-уведомления, RU-прокси.", text)


class NothingBeforeTheLastAnswerTests(CombinedCase):
    def test_inventory_is_untouched_at_every_question(self) -> None:
        self.run_deploy(
            "--enable-standby-exit", "--enable-loss-switch", "--enable-exit-warp", "--enable-ru-proxy",
            answers=STANDBY_ANSWERS + ["y", "proxy.example.net", "1080", "", "2"],
            hidden=["initial-password", "", ""],
        )
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(len(self.questions()), 12)
        # Вопросы и установка ключа: всё это время inventory был прежним.
        self.assertEqual(self.untouched, [True] * len(self.untouched))
        self.assertNotEqual(self.snapshot(), self.before)

    def test_key_reaches_the_new_server_after_the_last_question_and_before_the_write(self) -> None:
        self.run_deploy(
            "--enable-standby-exit", "--enable-exit-warp",
            answers=STANDBY_ANSWERS + ["y"], hidden=["initial-password"],
        )
        kinds = [kind for kind, _text in self.events]
        self.assertEqual(kinds.count("ключ"), 1)
        self.assertEqual(kinds.index("ключ"), kinds.count("вопрос"))
        self.assertLess(kinds.index("ключ"), kinds.index("deploy"))
        self.assertIn(deploy.EXIT_WARP_QUESTION, self.events[kinds.index("ключ") - 1][1])
        standby = self.exit_hosts()[STANDBY]
        self.assertEqual(standby["security_automation_source_ipv4"], "192.0.2.10")

    def test_declined_terms_leave_every_file_as_it_was(self) -> None:
        text = self.run_deploy("--enable-dns-via-exit", "--enable-exit-warp", answers=["n"])
        self.assertIsInstance(self.stopped, SystemExit)
        self.assertEqual(self.stopped.code, 0)
        self.assert_nothing_changed()
        self.assertIn("Выход через WARP оставлен выключенным.", text)
        self.assertIn(f"{STOPPED}: ни одна из названных функций не включена и не выключена", text)
        self.assertIn("их изменения в inventory не записаны, серверы не менялись.", text)
        self.assertNotIn("Production inventory обновлён", text)
        self.assertNotIn("Будет включено", text)

    def test_declined_confirmation_after_the_server_was_named_does_not_touch_the_server(self) -> None:
        self.run_deploy(
            "--enable-standby-exit", "--enable-size-masking",
            answers=STANDBY_ANSWERS + ["n"], hidden=["initial-password"],
        )
        self.assertIsInstance(self.stopped, SystemExit)
        self.assertIn("Маскировка размеров пакетов не изменена", str(self.stopped.code))
        self.assertIn(STOPPED, str(self.stopped.code))
        self.assert_nothing_changed()
        self.bootstrap.assert_not_called()

    def test_interrupted_question_leaves_every_file_as_it_was(self) -> None:
        text = self.run_deploy(
            "--enable-exit-warp", "--enable-ru-proxy",
            answers=["y", "proxy.example.net"], interrupt_at="Порт SOCKS5-прокси",
        )
        self.assertIsInstance(self.stopped, KeyboardInterrupt)
        self.assert_nothing_changed()
        self.assertIn(STOPPED, text)

    def test_interruption_after_secrets_were_typed_leaves_the_vault_as_it_was(self) -> None:
        # RU-прокси спрошен целиком, его пароль уже зашифрован в копии Vault.
        with mock.patch.object(deploy, "prompt_telegram_credentials", side_effect=KeyboardInterrupt):
            text = self.run_deploy(
                "--enable-ru-proxy", "--enable-telegram",
                answers=["proxy.example.net", "1080", "", "2"], hidden=["user", "secret"],
            )
        self.assertIsInstance(self.stopped, KeyboardInterrupt)
        self.assert_nothing_changed()
        self.assertNotIn("vault_proxy_password", read_vault(self.vault_path))
        self.assertIn(STOPPED, text)

    def test_missing_requirement_stops_the_run_before_anything_is_written(self) -> None:
        # Резервного EXIT нет ни в inventory, ни в этом запуске.
        self.run_deploy("--enable-dns-via-exit", "--enable-loss-switch", "--enable-exit-warp")
        self.assertIn("работает только с резервным EXIT", str(self.stopped.code))
        self.assertIn(STOPPED, str(self.stopped.code))
        self.assert_nothing_changed()
        self.assertEqual(self.questions(), [])

    def test_consent_cannot_be_given_without_a_terminal(self) -> None:
        self.run_deploy("--enable-dns-via-exit", "--enable-exit-warp", terminal=False)
        self.assertIn("только с согласия владельца", str(self.stopped.code))
        self.assert_nothing_changed()

    def test_failed_key_installation_leaves_the_inventory_and_says_what_may_remain(self) -> None:
        self.bootstrap_result = SystemExit("Не удалось установить SSH-ключ на резервный EXIT")
        self.run_deploy(
            "--enable-standby-exit", "--enable-dns-via-exit",
            answers=STANDBY_ANSWERS, hidden=["initial-password"],
        )
        message = str(self.stopped.code)
        self.assertIn("Не удалось установить SSH-ключ", message)
        self.assertIn("их изменения в inventory не записаны.", message)
        self.assertIn("(203.0.113.7) мог быть поставлен управляющий SSH-ключ", message)
        self.assert_nothing_changed()

    def test_copy_of_the_inventory_is_private_and_removed(self) -> None:
        seen: list[tuple[Path, int, int]] = []
        real = deploy.set_dns_via_exit

        def watch(production: Path, enabled: bool) -> bool:
            workspace = production.parent
            seen.append((
                production,
                workspace.stat().st_mode & 0o777,
                (production / "group_vars" / "all" / "vault.yml").stat().st_mode & 0o777,
            ))
            return real(production, enabled)

        with mock.patch.object(deploy, "set_dns_via_exit", side_effect=watch):
            self.run_deploy("--enable-dns-via-exit", "--disable-exit-warp")
        self.assertIsNone(self.stopped, self.stopped)
        (staged, workspace_mode, vault_mode), = seen
        self.assertEqual(staged.parent.parent, self.state_root)
        self.assertNotEqual(staged, self.production)
        # Каталог копии закрыт от остальных пользователей, права файлов прежние.
        self.assertEqual(workspace_mode, 0o700)
        self.assertEqual(vault_mode, self.vault_path.stat().st_mode & 0o777)
        self.assertFalse(staged.parent.exists())
        self.assertEqual(self.all_path.stat().st_mode & 0o777, 0o600)

    def test_copy_left_by_a_killed_run_is_removed_and_a_fresh_one_is_kept(self) -> None:
        self.state_root.mkdir(parents=True)
        old = self.state_root / "feature-switches-old"
        fresh = self.state_root / "feature-switches-fresh"
        old.mkdir()
        fresh.mkdir()
        two_days_ago = time.time() - 2 * 86400
        os.utime(old, (two_days_ago, two_days_ago))
        self.run_deploy("--enable-dns-via-exit", "--disable-exit-warp")
        self.assertFalse(old.exists())
        self.assertTrue(fresh.exists())

    def test_file_that_cannot_be_returned_is_named_and_the_others_are_still_returned(self) -> None:
        # Запись прервана, и первый же возврат не удался (например, кончилось место):
        # остальные файлы всё равно возвращаются, а невозвращённый назван.
        staged = self.root / "staged"
        deploy.shutil.copytree(self.production, staged)
        with mock.patch("builtins.print"):
            deploy.set_dns_via_exit(staged, True)
        entry = deploy.load_yaml(staged / "group_vars" / "entry.yml")
        entry["entry_ru_proxy_enabled"] = True
        deploy.yaml_write(staged / "group_vars" / "entry.yml", entry)
        before = self.snapshot()
        real, calls = deploy.restore_file, []

        def failing(path: Path, content: bytes | None) -> None:
            calls.append(path)
            if len(calls) in (2, 3):
                raise OSError(28, "No space left on device")
            real(path, content)

        with mock.patch.object(deploy, "restore_file", side_effect=failing), \
                self.assertRaises(deploy.StagedWriteError) as raised:
            deploy.write_staged_inventory(staged, self.production)
        # Первый файл записан, второй не записался; возврат первого не удался, второго - удался.
        self.assertEqual([path.name for path in raised.exception.unrestored], [calls[0].name])
        self.assertEqual(len(calls), 4)
        after = self.snapshot()
        changed = sorted(name for name in before if before[name] != after.get(name))
        self.assertEqual(len(changed), 1)

    def test_interrupted_write_returns_the_files_already_replaced(self) -> None:
        staged = self.root / "staged"
        deploy.shutil.copytree(self.production, staged)
        with mock.patch("builtins.print"):
            deploy.set_dns_via_exit(staged, True)
        entry = deploy.load_yaml(staged / "group_vars" / "entry.yml")
        entry["entry_ru_proxy_enabled"] = True
        deploy.yaml_write(staged / "group_vars" / "entry.yml", entry)
        before = self.snapshot()
        real, calls = deploy.restore_file, []

        def failing(path: Path, content: bytes | None) -> None:
            calls.append(path)
            if len(calls) == 2:
                raise KeyboardInterrupt
            real(path, content)

        with mock.patch.object(deploy, "restore_file", side_effect=failing), \
                self.assertRaises(KeyboardInterrupt):
            deploy.write_staged_inventory(staged, self.production)
        # Первый файл был заменён и возвращён, второй не тронут.
        self.assertEqual(len(calls), 4)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(
            sorted(path.name for path in deploy.write_staged_inventory(staged, self.production)),
            ["entry.yml", "main.yml"],
        )
        self.assertIs(deploy.load_yaml(self.all_path)["entry_dns_default_via_exit"], True)


class StandbyExitInACombinedRunTests(CombinedCase):
    def test_server_is_written_exactly_as_by_its_own_command(self) -> None:
        start = self.snapshot()
        self.assertTrue(self.enable(address="203.0.113.7"))
        alone = self.exit_hosts()[STANDBY]
        alone_entry = deploy.load_yaml(self.entry_path)
        alone_vault = read_vault(self.vault_path)
        for name, content in start.items():
            (self.production / name).write_bytes(content)
        self.run_deploy(
            "--enable-standby-exit", "--disable-exit-warp",
            answers=STANDBY_ANSWERS, hidden=["initial-password"],
        )
        self.assertIsNone(self.stopped, self.stopped)
        combined = self.exit_hosts()[STANDBY]
        self.assertEqual(list(combined), list(alone))
        random_keys = {"exit_awg_obfuscation", "awg3_transit_obfuscation"}
        for key in set(alone) - random_keys:
            self.assertEqual(combined[key], alone[key], key)
        self.assertEqual(list(deploy.load_yaml(self.entry_path)), list(alone_entry))
        self.assertEqual(sorted(read_vault(self.vault_path)), sorted(alone_vault))
        self.assertIs(deploy.load_yaml(self.all_path)["security_finalize_admin_access"], False)

    def test_password_typed_again_at_the_key_installation_is_the_one_kept(self) -> None:
        self.bootstrap_result = "second-password"
        self.run_deploy(
            "--enable-standby-exit", "--enable-dns-via-exit",
            answers=["203.0.113.7", "ubuntu", "22", "56777"], hidden=["initial-password"],
        )
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(read_vault(self.vault_path)["vault_exit_standby_become_password"], "second-password")
        self.assertEqual(
            self.exit_hosts()[STANDBY]["ansible_become_password"], "{{ vault_exit_standby_become_password }}"
        )

    def test_own_command_still_installs_the_key_before_it_writes(self) -> None:
        text = self.run_deploy(
            "--enable-standby-exit", answers=STANDBY_ANSWERS, hidden=["initial-password"]
        )
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(self.exit_hosts()[STANDBY]["security_automation_source_ipv4"], "192.0.2.10")
        self.assertNotIn("Функций в этом запуске", text)
        self.assertEqual(self.site_runs(), 1)

    def test_transport_names_are_checked_against_the_server_named_in_the_same_run(self) -> None:
        self.addresses = {"st-4k7m2x.example.com": "192.0.2.20", "lm-9vu8g1.example.com": "203.0.113.7"}
        text = self.run_deploy(
            "--enable-fallback-transport", "--enable-standby-exit",
            answers=STANDBY_ANSWERS + ["443", "st-4k7m2x.example.com", "lm-9vu8g1.example.com"],
            hidden=["initial-password"],
        )
        self.assertIsNone(self.stopped, self.stopped)
        hosts = self.exit_hosts()
        self.assertEqual(hosts["exit-managed"]["transit_tls_server_name"], "st-4k7m2x.example.com")
        self.assertEqual(hosts[STANDBY]["transit_tls_server_name"], "lm-9vu8g1.example.com")
        self.assertIs(deploy.load_yaml(self.all_path)["transit_tls_enabled"], True)
        self.assertEqual(sorted(read_vault(self.vault_path)["vault_transit_tls"]), ["exit-managed", STANDBY])
        self.assertIn("Имя для резервного EXIT (203.0.113.7)", self.questions()[-1])
        self.assertEqual(self.site_runs(), 1)
        self.assertIn("Будет включено: резервный EXIT, запасной транспорт туннеля.", text)

    def test_name_that_points_elsewhere_stops_the_run_before_the_server_is_touched(self) -> None:
        self.addresses = {"st-4k7m2x.example.com": "192.0.2.20", "lm-9vu8g1.example.com": "198.51.100.99"}
        self.run_deploy(
            "--enable-standby-exit", "--enable-fallback-transport",
            answers=STANDBY_ANSWERS + ["443", "st-4k7m2x.example.com", "lm-9vu8g1.example.com"],
            hidden=["initial-password"],
        )
        self.assertIn("указывает на 198.51.100.99", str(self.stopped.code))
        self.assert_nothing_changed()
        self.bootstrap.assert_not_called()

    def test_masking_and_first_packet_cover_the_tunnel_of_the_new_server(self) -> None:
        self.run_deploy(
            "--enable-dns-signature", "--enable-size-masking", "--enable-standby-exit",
            answers=STANDBY_ANSWERS + ["y", "y"], hidden=["initial-password"],
        )
        self.assertIsNone(self.stopped, self.stopped)
        entry = deploy.load_yaml(self.entry_path)
        standby = self.exit_hosts()[STANDBY]
        self.assertEqual(standby["exit_awg_obfuscation"], entry["entry_standby_exit_obfuscation"])
        for profile in (entry["entry_awg1_obfuscation"], entry["entry_standby_exit_obfuscation"]):
            self.assertNotIn("-", str(profile["h1"]))
            self.assertEqual(deploy.awg_signature_kind(profile["i1"]), "dns")
        self.assertIs(deploy.load_yaml(self.all_path)["awg3_random_trailers"], True)
        self.assertEqual(self.site_runs(), 1)

    def test_both_disconnections_take_one_deploy(self) -> None:
        self.add_standby()
        self.add_transport()
        entry = deploy.load_yaml(self.entry_path)
        entry[deploy.LOSS_SWITCH_KEY] = True
        deploy.yaml_write(self.entry_path, entry)
        text = self.run_deploy(
            "--disable-standby-exit", "--disable-fallback-transport", "--disable-loss-switch",
            answers=["y", "y"],
        )
        self.assertIsNone(self.stopped, self.stopped)
        self.assertEqual(list(self.exit_hosts()), ["exit-managed"])
        self.assertNotIn("transit_tls_server_name", self.exit_hosts()["exit-managed"])
        self.assertNotIn("transit_tls_enabled", deploy.load_yaml(self.all_path))
        entry = deploy.load_yaml(self.entry_path)
        self.assertFalse([key for key in entry if key.startswith("entry_standby_exit_")])
        self.assertNotIn(deploy.LOSS_SWITCH_KEY, entry)
        vault = read_vault(self.vault_path)
        self.assertNotIn("vault_transit_tls", vault)
        self.assertNotIn("vault_awg_standby_exit_private_key", vault)
        self.assertEqual(self.site_runs(), 1)
        self.assertIn(
            "Будет выключено: уход с теряющего пути, запасной транспорт туннеля, резервный EXIT.", text
        )
        # Сначала транспорт, затем сервер: иначе отключение сервера было бы отклонено.
        self.assertIn("Выключить запасной транспорт туннеля", self.questions()[0])
        self.assertIn("Отключить резервный EXIT", self.questions()[1])
        # Записи known_hosts убираются после записи inventory, а не во время вопросов.
        self.assertEqual(len(self.forgotten), 1)
        self.assertEqual(self.forgotten[0][0], "203.0.113.7")
        self.assertIs(self.untouched[[kind for kind, _ in self.events].index("known_hosts")], False)

    def test_declined_disconnection_keeps_the_host_keys_and_the_transport(self) -> None:
        self.add_standby()
        self.add_transport()
        text = self.run_deploy(
            "--disable-fallback-transport", "--disable-standby-exit", answers=["y", "n"]
        )
        self.assertEqual(self.stopped.code, 0)
        self.assert_nothing_changed()
        self.assertEqual(self.forgotten, [])
        self.assertIn("Резервный EXIT оставлен подключённым.", text)
        self.assertIs(deploy.load_yaml(self.all_path)["transit_tls_enabled"], True)


class RefusalTests(CombinedCase):
    def refused(self, *flags: str, resume: bool = True) -> str:
        self.run_deploy(*flags, resume=resume)
        self.assertIsInstance(self.stopped, SystemExit, flags)
        self.assertEqual(self.stopped.code, 2, flags)
        self.assertEqual(self.events, [], flags)
        self.assertEqual(self.snapshot(), self.before)
        return self.errors

    def test_feature_cannot_be_switched_on_and_off_in_one_run(self) -> None:
        self.assertEqual(len(deploy.FEATURE_TITLES), 21)
        for feature in deploy.FEATURE_TITLES:
            with self.subTest(feature=feature):
                other = "--disable-telegram" if feature == "ru-proxy" else "--disable-ru-proxy"
                message = self.refused(f"--enable-{feature}", f"--disable-{feature}", other)
                self.assertIn(f"--enable-{feature} и --disable-{feature} нельзя указывать вместе", message)

    def test_standby_exit_cannot_leave_together_with_a_feature_that_needs_it(self) -> None:
        for feature in ("fallback-transport", "ssh-transport", "loss-switch", "fastest-path", "cold-standby",
                        "reverse-probe"):
            with self.subTest(feature=feature):
                message = self.refused(f"--enable-{feature}", "--disable-standby-exit")
                self.assertIn(f"--disable-standby-exit и --enable-{feature} нельзя указывать вместе", message)
                self.assertIn("работает только с резервным EXIT. Уберите одну из команд", message)
                self.assertIn(deploy.FEATURE_TITLES[feature], message)

    def test_ssh_transport_cannot_come_while_the_tls_one_leaves(self) -> None:
        message = self.refused("--enable-ssh-transport", "--disable-fallback-transport")
        self.assertIn("--disable-fallback-transport и --enable-ssh-transport нельзя указывать вместе", message)

    def test_other_kinds_of_runs_still_go_alone(self) -> None:
        for separate in SEPARATE_RUNS:
            for switches in (("--enable-dns-via-exit",), ("--enable-exit-warp",),
                             ("--enable-exit-warp", "--enable-reverse-probe")):
                with self.subTest(separate=separate, switches=switches):
                    self.refused(*switches, *separate)

    def test_refusal_names_the_command_that_goes_alone(self) -> None:
        message = self.refused("--enable-exit-warp", "--enable-reverse-probe", "--replace-exit")
        self.assertIn("--replace-exit выполняется отдельным запуском: kalimera-deploy --resume --replace-exit", message)
        self.assertIn("ставит новый сервер на место прежнего", message)
        # Восстановление FRONT на новом сервере тоже идёт одно: ни с функциями
        # каскада, ни с заменой EXIT в том же запуске.
        message = self.refused("--enable-exit-warp", "--restore-front")
        self.assertIn("--restore-front выполняется отдельным запуском: kalimera-deploy --resume --restore-front", message)
        message = self.refused("--replace-exit", "--restore-front")
        self.assertIn("выполняется отдельным запуском", message)
        message = self.refused("--enable-exit-warp", "--enable-size-masking", "--enable-mobile")
        self.assertIn("--enable-mobile выполняется отдельным запуском, без --enable-size-masking", message)
        self.assertIn("объединяются только команды --enable-... и --disable-...", message)
        message = self.refused("--enable-exit-warp", "--enable-front-site", "--update-xray")
        self.assertIn("--update-xray выполняется отдельным запуском", message)
        message = self.refused("--enable-loss-switch", "--enable-reverse-probe", "--update-xray")
        self.assertIn("нельзя объединять с обновлениями компонентов", message)

    def test_every_switch_needs_resume(self) -> None:
        for switch in deploy.FEATURE_SWITCHES:
            with self.subTest(flag=switch.flag):
                self.assertIn(
                    f"{switch.flag} используется только вместе с --resume",
                    self.refused(switch.flag, resume=False),
                )


class SingleCommandTests(CombinedCase):
    """Одна команда идёт прежним путём: без копии inventory и без общего списка."""

    def run_alone(self, *flags: str, **arguments: object) -> str:
        with mock.patch.object(deploy, "apply_feature_switches", side_effect=AssertionError("общий запуск")), \
                mock.patch.object(deploy.tempfile, "mkdtemp", side_effect=AssertionError("копия inventory")):
            return self.run_deploy(*flags, **arguments)

    def test_one_feature_is_written_at_once_with_its_usual_messages(self) -> None:
        text = self.run_alone("--enable-dns-via-exit")
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIs(deploy.load_yaml(self.all_path)["entry_dns_default_via_exit"], True)
        note = "Production inventory обновлён: зарубежные имена будет разрешать резолвер EXIT внутри туннеля."
        self.assertLess(text.index(note), self.deploy_started[0])
        self.assertGreaterEqual(
            text.index("Зарубежные имена разрешает резолвер EXIT внутри туннеля, каскад проверен."),
            self.deploy_started[-1],
        )
        for phrase in ("Функций в этом запуске", "Будет включено", "1 из 1"):
            self.assertNotIn(phrase, text)
        self.assertEqual(self.site_runs(), 1)

    def test_declined_terms_end_the_run_as_before(self) -> None:
        text = self.run_alone("--enable-exit-warp", answers=["n"])
        self.assertEqual(self.stopped.code, 0)
        self.assertIn("Выход через WARP оставлен выключенным.", text)
        self.assertNotIn(STOPPED, text)
        self.assertEqual(self.snapshot(), self.before)

    def test_plain_resume_reports_the_plain_result(self) -> None:
        text = self.run_alone()
        self.assertIsNone(self.stopped, self.stopped)
        self.assertIn("Существующая конфигурация повторно применена и успешно проверена.", text)
        self.assertEqual(self.site_runs(), 1)

    def test_command_that_goes_alone_keeps_its_message(self) -> None:
        with mock.patch.object(deploy, "replace_exit") as replaced:
            text = self.run_alone("--replace-exit")
        replaced.assert_called_once()
        self.assertIn("Основной EXIT заменён, каскад проверен.", text)


class TableTests(unittest.TestCase):
    def test_every_switch_of_every_feature_is_in_the_order_once(self) -> None:
        flags = [switch.flag for switch in deploy.FEATURE_SWITCHES]
        expected = {f"--{action}-{feature}" for feature in deploy.FEATURE_TITLES for action in ("enable", "disable")}
        self.assertEqual(len(flags), 42)
        self.assertEqual(set(flags), expected)

    def test_features_that_others_need_come_first(self) -> None:
        order = [switch.flag for switch in deploy.FEATURE_SWITCHES]
        for feature in deploy.FEATURES_NEEDING_STANDBY_EXIT:
            self.assertLess(order.index("--enable-standby-exit"), order.index(f"--enable-{feature}"), feature)
            self.assertLess(order.index(f"--disable-{feature}"), order.index("--disable-standby-exit"), feature)
        # Профиль туннеля нового сервера должен существовать до того, как его меняют.
        for flag in ("--enable-size-masking", "--enable-dns-signature"):
            self.assertLess(order.index("--enable-standby-exit"), order.index(flag))

    def test_every_switch_has_a_message_after_the_deploy(self) -> None:
        for switch in deploy.FEATURE_SWITCHES:
            out = io.StringIO()
            with self.subTest(flag=switch.flag), contextlib.redirect_stdout(out):
                self.assertTrue(deploy.report_feature_completion([deploy.single_switch_arguments(switch)]))
            self.assertIn("каскад проверен", out.getvalue(), switch.flag)
        self.assertFalse(deploy.report_feature_completion([]))

    def test_switch_names_its_feature_and_its_argument(self) -> None:
        switch = next(item for item in deploy.FEATURE_SWITCHES if item.flag == "--disable-fallback-transport")
        self.assertEqual(
            (switch.enable, switch.feature, switch.title, switch.attribute),
            (False, "fallback-transport", "запасной транспорт туннеля", "disable_fallback_transport"),
        )


@unittest.skipIf(os.name == "nt" or BASH is None, "нужен bash")
class GatewayTests(unittest.TestCase):
    """Шлюз команд администратора: общий запуск и пароль sudo."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        script = self.repo / "deploy"
        script.write_text('#!/usr/bin/env bash\nprintf "deploy %s\\n" "$*"\n', encoding="utf-8")
        script.chmod(0o755)

    def run_gateway(self, tier: str, *arguments: str) -> subprocess.CompletedProcess[str]:
        text = render(
            GATEWAY,
            awg_node_role="entry",
            security_controller_repo_path=str(self.repo),
            security_admin_command_tier=tier,
            security_admin_password_command_path="/usr/local/libexec/kalimera-admin-password",
        )
        # Тест идёт не от root: проверяется разбор аргументов, а не права.
        path = self.root / f"gateway-{tier}"
        path.write_text(text.replace("[[ $EUID -eq 0 ]]", "true"), encoding="utf-8")
        return subprocess.run(
            [BASH, str(path), "kalimera-deploy", *arguments], capture_output=True, text=True, timeout=30
        )

    def test_several_features_are_accepted_in_one_run(self) -> None:
        # Переключение функций меняет каскад: раньше такой запуск шёл и под именем
        # без пароля, теперь шлюз выполняет его только с паролем sudo.
        for flags in (
            ("--enable-exit-warp", "--enable-reverse-probe"),
            ("--enable-reverse-probe", "--enable-exit-warp", "--enable-loss-switch"),
            ("--disable-standby-exit", "--disable-fallback-transport"),
            tuple(f"--enable-{feature}" for feature in deploy.FEATURE_TITLES
                  if feature not in ("standby-exit", "third-exit")),
            tuple(f"--disable-{feature}" for feature in deploy.FEATURE_TITLES),
        ):
            with self.subTest(flags=flags):
                result = self.run_gateway("password", "--resume", *flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "deploy --resume " + " ".join(flags))
                refused = self.run_gateway("open", "--resume", *flags)
                self.assertEqual((refused.returncode, refused.stdout), (2, ""))
                self.assertIn("только с паролем sudo", refused.stderr)
                self.assertIn(
                    "/usr/local/libexec/kalimera-admin-password kalimera-deploy --resume " + " ".join(flags),
                    refused.stderr,
                )

    def test_run_with_a_new_server_needs_the_password_wherever_the_flag_stands(self) -> None:
        for flags in (
            ("--enable-standby-exit", "--enable-loss-switch"),
            ("--enable-loss-switch", "--enable-standby-exit"),
            ("--enable-exit-warp", "--enable-standby-exit", "--enable-reverse-probe"),
        ):
            with self.subTest(flags=flags):
                refused = self.run_gateway("open", "--resume", *flags)
                self.assertEqual(refused.returncode, 2)
                self.assertEqual(refused.stdout, "")
                self.assertIn("только с паролем sudo", refused.stderr)
                self.assertIn(
                    "/usr/local/libexec/kalimera-admin-password kalimera-deploy --resume " + " ".join(flags),
                    refused.stderr,
                )
                allowed = self.run_gateway("password", "--resume", *flags)
                self.assertEqual(allowed.returncode, 0, allowed.stderr)
                self.assertEqual(allowed.stdout.strip(), "deploy --resume " + " ".join(flags))

    def test_anything_else_in_a_combined_run_is_refused(self) -> None:
        for arguments in (
            ("--resume", "--enable-exit-warp", "--replace-exit"),
            ("--resume", "--replace-exit", "--enable-exit-warp"),
            ("--resume", "--enable-exit-warp", "--replace-front"),
            ("--resume", "--enable-exit-warp", "--update-xray"),
            ("--resume", "--enable-exit-warp", "--enable-front"),
            ("--resume", "--enable-exit-warp", "--enable-mobile"),
            ("--resume", "--enable-exit-warp", "--summary"),
            ("--resume", "--enable-exit-warp", "--terminal-only"),
            ("--resume", "--enable-exit-warp", "--repo-root=/tmp/x"),
            ("--resume", "--enable-exit-warp", "--restore-entry", "/tmp/x"),
            ("--resume", "--enable-exit-warp", "--enable-reverse-probe extra"),
            ("--resume", "--resume", "--enable-exit-warp"),
            ("--enable-exit-warp", "--enable-reverse-probe"),
            ("--enable-exit-warp", "--resume", "--enable-reverse-probe"),
            # Первым стоит не --resume: остальные аргументы сами по себе разрешены.
            ("--repo-root=/tmp/x", "--enable-exit-warp", "--enable-reverse-probe"),
            ("--enable-loss-switch", "--enable-exit-warp", "--enable-reverse-probe"),
            ("--resume --enable-loss-switch", "--enable-exit-warp", "--enable-reverse-probe"),
            ("--resume --enable-exit-warp", "--enable-reverse-probe"),
            ("--resume", "--enable-exit-warp", ""),
            ("--resume", "--unknown"),
            ("--resume", ""),
        ):
            for tier in ("open", "password"):
                with self.subTest(arguments=arguments, tier=tier):
                    result = self.run_gateway(tier, *arguments)
                    self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)
                    self.assertIn("Разрешено: kalimera-deploy --resume", result.stderr)
                    self.assertIn("можно указывать вместе", result.stderr)

    def test_single_commands_are_decided_the_same_way(self) -> None:
        # Одна команда и обычное применение - тоже изменения: с паролем sudo.
        self.assertEqual(self.run_gateway("password", "--resume", "--enable-exit-warp").stdout.strip(),
                         "deploy --resume --enable-exit-warp")
        self.assertEqual(self.run_gateway("password", "--resume").stdout.strip(), "deploy --resume")
        for arguments in (("--resume", "--enable-exit-warp"), ("--resume",), ("--resume", "--enable-standby-exit")):
            refused = self.run_gateway("open", *arguments)
            self.assertEqual((refused.returncode, refused.stdout), (2, ""), arguments)
            self.assertIn("только с паролем sudo", refused.stderr)
        # Просмотр остаётся без пароля.
        self.assertEqual(self.run_gateway("open", "--attach").stdout.strip(), "deploy --attach")

    def test_gateway_knows_every_switch_of_the_installer(self) -> None:
        for switch in deploy.FEATURE_SWITCHES:
            other = "--disable-ru-proxy" if switch.feature != "ru-proxy" else "--disable-telegram"
            with self.subTest(flag=switch.flag):
                result = self.run_gateway("password", "--resume", switch.flag, other)
                self.assertEqual(result.returncode, 0, result.stderr)


class DocumentationTests(unittest.TestCase):
    def test_combined_runs_are_described_where_the_owner_looks(self) -> None:
        guide = (ROOT / "docs" / "interactive-deploy.md").read_text(encoding="utf-8")
        for phrase in (
            "## Несколько функций одним запуском",
            "kalimera-deploy --resume --enable-exit-warp --enable-reverse-probe",
            "--replace-exit",
            "Запуск остановлен до записи",
        ):
            self.assertIn(phrase, guide)
        for name, phrase in (
            ("operations.md", "kalimera-deploy --resume --enable-exit-warp --enable-reverse-probe"),
            ("operations.en.md", "kalimera-deploy --resume --enable-exit-warp --enable-reverse-probe"),
        ):
            self.assertIn(phrase, (ROOT / "docs" / name).read_text(encoding="utf-8"))


class ShellRoutingTests(unittest.TestCase):
    """Функция kalimera-deploy в оболочке администратора: запуск с новым сервером сразу идёт с паролем sudo.

    Остальные запуски идут общим путём (_kalimera_admin): нужен ли форме пароль,
    там отвечает сам шлюз.
    """

    TEMPLATE = (
        Path(__file__).parents[1] / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2"
    ).read_text(encoding="utf-8")

    def route(self, *arguments: str) -> str:
        import shlex
        import subprocess

        start = self.TEMPLATE.index("    function kalimera-deploy {")
        function = self.TEMPLATE[start:self.TEMPLATE.index("\n    }\n", start) + 7]
        self.assertNotIn("{{", function)
        script = (
            "_kalimera_admin() { printf 'общий путь\\n'; }\n"
            "_kalimera_admin_password() { printf 'с паролем\\n'; }\n"
            f"{function}\n"
            f"kalimera-deploy {' '.join(shlex.quote(item) for item in arguments)}\n"
        )
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_combined_run_with_a_new_standby_exit_goes_through_the_password(self) -> None:
        for arguments in (
            ("--resume", "--enable-standby-exit", "--enable-exit-warp"),
            ("--resume", "--enable-exit-warp", "--enable-standby-exit"),
            ("--resume", "--enable-loss-switch", "--enable-standby-exit", "--enable-reverse-probe"),
            ("--resume", "--enable-standby-exit"),
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.route(*arguments), "с паролем")

    def test_other_runs_go_the_common_way(self) -> None:
        # Раньше общий путь значил «без пароля». Теперь на нём уровень формы
        # называет шлюз, и применение конфигурации тоже спрашивает пароль sudo
        # (tests/test_audit_owner_gateway.py).
        for arguments in (
            ("--resume",),
            ("--resume", "--enable-exit-warp", "--enable-reverse-probe"),
            ("--resume", "--disable-standby-exit", "--disable-exit-warp"),
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.route(*arguments), "общий путь")


class VisibleErrorTests(unittest.TestCase):
    def test_task_that_only_deletes_a_file_shows_why_it_failed(self) -> None:
        # На рабочем каскаде задача упала из-за тайм-аута sudo, а экран deploy
        # показал лишь «вывод скрыт».
        import yaml

        tasks = yaml.safe_load(
            (Path(__file__).parents[1] / "roles" / "awg3_transit" / "tasks" / "main.yml").read_text(encoding="utf-8")
        )
        task = next(item for item in tasks if item["name"].startswith("Удаление невыбранной конфигурации"))
        self.assertEqual(task["ansible.builtin.file"]["state"], "absent")
        self.assertNotIn("no_log", task)


class DomainsCommandTests(CombinedCase):
    """kalimera-deploy --domains целиком, от точки входа: серверов команда не касается."""

    def setUp(self) -> None:
        super().setUp()
        deploy.yaml_write(self.front_path, {
            "awg_node_role": "front", "front_enabled": True, "front_access_modes": ["cdn"],
            "front_cdn_domain": "cdn.example.com", "front_origin_domain": "front.example.com", "front_xhttp_path": "/Path123"})

    def test_domain_is_accepted_without_any_deploy(self) -> None:
        certificate = {"names": ["one.example.net"], "days": 60}
        with mock.patch.object(deploy, "http_status", return_value=400), \
                mock.patch.object(deploy, "served_certificate", return_value=certificate):
            output = self.run_deploy("--domains", "add", "one.example.net", resume=False)
        self.assertIsNone(self.stopped, self.errors)
        self.assertIn("one.example.net принят", output)
        self.assertEqual(deploy.load_yaml(self.front_path)["front_spare_cdn_domains"], ["one.example.net"])
        self.assertEqual(self.ansible.call_count, 0)
        output = self.run_deploy("--domains", resume=False)
        self.assertIsNone(self.stopped, self.errors)
        self.assertIn("one.example.net", output)
        self.assertIn("очередь пуста", output)
        self.assert_nothing_changed()

    def test_list_waits_for_nobody_and_a_change_waits_for_the_deploy(self) -> None:
        with mock.patch.object(deploy.SESSION, "acquire", return_value="Сейчас идёт kalimera-deploy") as acquire:
            self.run_deploy("--domains", resume=False)
            self.assertIsNone(self.stopped, self.errors)
            acquire.assert_not_called()
            self.run_deploy("--domains", "remove", "one.example.net", resume=False)
            self.assertIn("Сейчас идёт kalimera-deploy", str(self.stopped))
        self.assert_nothing_changed()

    def test_command_goes_alone(self) -> None:
        for flags in (("--domains", "check", "--resume"), ("--dns-api", "--domains")):
            with self.subTest(flags=flags):
                self.run_deploy(*flags, resume=False)
                self.assertEqual(self.stopped.code, 2)
                self.assert_nothing_changed()


if __name__ == "__main__":
    unittest.main()
