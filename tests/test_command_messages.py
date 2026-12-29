"""Сообщения команд управления описывают то, что произошло на самом деле.

Повод: на рабочем каскаде "proxy-domain del vk.ru" отвечала "vk.ru удалён из
proxy-domain", хотя домена в списке не было. Те же проверки сделаны для остальных
команд, где ответ не зависел от результата. Списки доменов и proxy-address
проверяются в test_selective_proxy.
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import jinja2

ROOT = Path(__file__).parents[1]
TEMPLATES = ROOT / "roles" / "operations" / "templates"

FAKE_TOOL = """#!/usr/bin/env bash
state={state}
name="$(basename "$0")"
printf '%s %s\\n' "$name" "$*" >>"$state/calls.log"
if [[ "$name" == fail2ban-client && "$*" == *unbanip* ]]; then
    cat "$state/unbanned.txt"
fi
"""


def render(name: str, **variables) -> str:
    # Нестрогий режим: проверяемая ветка использует малую часть переменных шаблона.
    env = jinja2.Environment(trim_blocks=True, keep_trailing_newline=True)
    env.filters["quote"] = lambda value: shlex.quote(str(value))
    env.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
    return env.from_string((TEMPLATES / name).read_text(encoding="utf-8")).render(**variables)


class CommandCase(unittest.TestCase):
    tools: tuple[str, ...] = ()

    def setUp(self) -> None:
        self.bash = shutil.which("bash")
        if self.bash is None or os.name == "nt":
            self.skipTest("нужен bash на Linux")
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.fakebin = self.dir / "bin"
        self.run_dir = self.dir / "run"
        self.fakebin.mkdir()
        self.run_dir.mkdir()
        self.calls = self.dir / "calls.log"
        self.calls.write_text("", encoding="utf-8")
        for name in self.tools:
            self.fake(self.fakebin / name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def fake(self, path: Path) -> Path:
        path.write_text(FAKE_TOOL.format(state=shlex.quote(str(self.dir))), encoding="utf-8")
        path.chmod(0o755)
        return path

    def install(self, name: str, text: str) -> Path:
        text = text.replace("[[ $EUID -eq 0 ]] ||", "true ||", 1)
        text = text.replace("/run/", f"{self.run_dir}/")
        path = self.dir / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
        return path

    def execute(self, script: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PATH": f"{self.fakebin}{os.pathsep}{os.environ['PATH']}"}
        return subprocess.run(
            [self.bash, str(script), *arguments], capture_output=True, text=True, env=env, timeout=60
        )

    def called(self, prefix: str) -> list[str]:
        return [line for line in self.calls.read_text(encoding="utf-8").splitlines() if line.startswith(prefix)]


class DirectPortsTests(CommandCase):
    def script(self, *, secrets: bool = False) -> Path:
        self.ports = self.dir / "ports.list"
        self.ports.write_text("", encoding="utf-8")
        self.seal_pending = self.run_dir / "kalimera-lists.seal-pending"
        routing = self.fake(self.dir / "awg-entry-routing")
        text = render(
            "ru-direct-ports.sh.j2",
            entry_ru_direct_tcp_ports_file=str(self.ports),
            entry_routing_script_path=str(routing),
            runtime_secrets_enabled=secrets,
            runtime_secrets_ctl_path=str(self.fake(self.dir / "kalimera-secretctl")),
        ).replace("/root/config-backups/entry/routing", str(self.dir / "backups"))
        return self.install("ru-direct-ports", text)

    def test_port_change_is_saved_into_the_encrypted_bundle(self) -> None:
        # Список лежит в tmpfs runtime-секретов: без seal порт пропадал после
        # перезагрузки ENTRY.
        script = self.script(secrets=True)
        self.assertEqual(self.execute(script, "add", "443").returncode, 0)
        self.assertEqual(self.called("kalimera-secretctl"), ["kalimera-secretctl seal"])
        self.execute(script, "add", "443")
        self.execute(script, "list")
        self.execute(script, "apply")
        self.assertEqual(len(self.called("kalimera-secretctl")), 1)

    def test_deferred_port_change_is_saved_when_it_is_applied(self) -> None:
        script = self.script(secrets=True)
        self.assertEqual(self.execute(script, "add", "443", "--defer").returncode, 0)
        self.assertEqual(self.called("kalimera-secretctl"), [])
        self.assertTrue(self.seal_pending.exists())
        self.assertEqual(self.execute(script, "apply").returncode, 0)
        self.assertEqual(self.called("kalimera-secretctl"), ["kalimera-secretctl seal"])
        self.assertFalse(self.seal_pending.exists())

    def test_without_runtime_secrets_nothing_is_sealed(self) -> None:
        script = self.script()
        self.assertNotIn("secretctl", script.read_text(encoding="utf-8"))
        self.assertEqual(self.execute(script, "add", "443").returncode, 0)
        self.assertEqual(self.called("kalimera-secretctl"), [])

    def test_messages_say_what_actually_happened(self) -> None:
        script = self.script()
        self.assertEqual(self.execute(script, "clear").stdout, "Политика прямых RU-портов уже пуста.\n")
        self.assertEqual(self.execute(script, "del", "443").stdout, "TCP-порт 443 не найден в прямом RU-маршруте.\n")
        self.assertFalse(self.called("awg-entry-routing"))
        self.assertEqual(self.execute(script, "add", "443").stdout, "TCP-порт 443 добавлен в прямой RU-маршрут.\n")
        self.assertEqual(self.execute(script, "add", "443").stdout, "TCP-порт 443 уже есть в прямом RU-маршруте.\n")
        self.assertEqual(len(self.called("awg-entry-routing apply")), 1)
        self.assertEqual(self.execute(script, "del", "443").stdout, "TCP-порт 443 удалён из прямого RU-маршрута.\n")
        self.execute(script, "add", "8443")
        self.assertEqual(self.execute(script, "clear").stdout, "Политика прямых RU-портов очищена.\n")


class Fail2BanResetTests(CommandCase):
    tools = ("fail2ban-client",)

    def reset(self, unbanned: str) -> subprocess.CompletedProcess[str]:
        (self.dir / "unbanned.txt").write_text(unbanned, encoding="utf-8")
        script = self.install("f2b-reset", (TEMPLATES / "f2b-reset.sh.j2").read_text(encoding="utf-8"))
        return self.execute(script, "203.0.113.7")

    def test_address_that_was_not_banned_is_reported_as_such(self) -> None:
        result = self.reset("0\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Адрес 203.0.113.7 не был заблокирован в jail sshd.", result.stdout)
        self.assertNotIn("удалён из блокировок", result.stdout)
        self.assertTrue(self.called("fail2ban-client set sshd unbanip 203.0.113.7"))

    def test_banned_address_is_reported_as_removed(self) -> None:
        result = self.reset("1\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Адрес 203.0.113.7 удалён из блокировок jail sshd.", result.stdout)


class ProxySwitchTests(CommandCase):
    tools = ("systemctl",)

    def script(self, *, enabled: bool, scope: str = "all") -> Path:
        self.manual = self.dir / "state" / "proxy.manual-off"
        text = render(
            "ru-proxy.sh.j2",
            entry_ru_proxy_enabled=enabled,
            entry_ru_proxy_scope=scope,
            entry_ru_proxy_disabled_flag=str(self.dir / "state" / "proxy.disabled"),
            entry_ru_proxy_manual_disabled_flag=str(self.manual),
            entry_routing_script_path=str(self.fake(self.dir / "awg-entry-routing")),
            awg_dns_policy_path=str(self.fake(self.dir / "awg-dns-policy")),
            entry_ru_proxy_watch_timer_name="awg-ru-proxy-watch.timer",
            entry_ru_proxy_watch_service_name="awg-ru-proxy-watch.service",
            entry_ru_proxy_connect_timeout=5,
            entry_ru_proxy_max_probe_time=10,
        )
        return self.install("ru-proxy", text)

    def test_switching_off_names_what_changes_in_each_scope(self) -> None:
        result = self.execute(self.script(enabled=True, scope="all"), "off")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "RU-трафик теперь выходит напрямую через ENTRY.\n")
        self.assertTrue(self.manual.exists())

        self.manual.unlink()
        result = self.execute(self.script(enabled=True, scope="selected"), "off")
        self.assertEqual(
            result.stdout,
            "RU-прокси выключен: адреса из proxy-domain и proxy-address теперь выходят напрямую через ENTRY.\n",
        )

    def test_repeated_switch_off_says_it_was_already_off(self) -> None:
        script = self.script(enabled=True, scope="selected")
        self.execute(script, "off")
        result = self.execute(script, "off")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "RU-прокси уже был выключен вручную; состояние применено повторно.\n")

    def test_switch_off_without_a_configured_proxy_changes_nothing(self) -> None:
        result = self.execute(self.script(enabled=False), "off")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout, "RU-прокси не настроен: российский трафик и так выходит напрямую через ENTRY.\n"
        )
        self.assertFalse(self.manual.exists())
        self.assertFalse(self.called("systemctl"))
        self.assertFalse(self.called("awg-entry-routing"))


class ProxySetResetTests(CommandCase):
    # Команда в начале проверяет наличие jq и sing-box.
    tools = ("jq", "sing-box")

    def reset(self, *, with_override: bool) -> subprocess.CompletedProcess[str]:
        config = self.dir / "config.json"
        config.write_text("{}", encoding="utf-8")
        self.override = self.dir / "proxy-override.json"
        if with_override:
            self.override.write_text("{}", encoding="utf-8")
        text = render(
            "ru-proxy-set.sh.j2",
            sing_box_runtime_override_path=str(self.override),
            runtime_secrets_enabled=False,
        )
        self.assertIn("readonly config=/etc/sing-box/config.json\n", text)
        text = text.replace("/etc/sing-box/config.json", str(config))
        self.assertIn(f"readonly override={shlex.quote(str(self.override))}\n", text)
        return self.execute(self.install("ru-proxy-set", text), "reset")

    def test_reset_without_an_override_says_there_is_nothing_to_remove(self) -> None:
        result = self.reset(with_override=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout, "Локального переопределения нет: параметры прокси уже берутся из inventory.\n"
        )

    def test_reset_removes_an_existing_override(self) -> None:
        result = self.reset(with_override=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Локальное переопределение удалено.", result.stdout)
        self.assertFalse(self.override.exists())


class TelegramMessageTests(CommandCase):
    def script(self, *, configured: bool = True, **variables) -> Path:
        """Мониторинг с подставными curl и server-audit; результат аудита - в audit.txt и audit.code."""
        env_file = self.dir / "telegram.env"
        if configured:
            env_file.write_text(
                "TELEGRAM_BOT_TOKEN=123456:test-token-value\nTELEGRAM_CHAT_ID=1\n", encoding="utf-8"
            )
        else:
            env_file.unlink(missing_ok=True)
        audit = self.dir / "server-audit"
        audit.write_text(
            "#!/usr/bin/env bash\n"
            f"cat {shlex.quote(str(self.dir / 'audit.txt'))}\n"
            f"exit \"$(cat {shlex.quote(str(self.dir / 'audit.code'))})\"\n",
            encoding="utf-8",
        )
        audit.chmod(0o755)
        curl = self.fakebin / "curl"
        curl.write_text(
            "#!/usr/bin/env bash\n"
            "cat >/dev/null\n"
            f"[[ ! -e {shlex.quote(str(self.dir / 'curl-fails'))} ]] || exit 22\n"
            'for argument in "$@"; do\n'
            f'    [[ "$argument" != text=* ]] || printf \'%s\\n---\\n\' "${{argument#text=}}" >>{shlex.quote(str(self.dir / "sent.txt"))}\n'
            "done\n",
            encoding="utf-8",
        )
        curl.chmod(0o755)
        self.fake(self.fakebin / "sleep")
        text = render(
            "telegram-monitor.sh.j2",
            awg_telegram_monitor_env_path=str(env_file),
            awg_telegram_monitor_state_dir=str(self.dir / "state"),
            awg_node_role="entry",
            entry_ru_proxy_enabled=False,
            awg_server_audit_path=str(audit),
            **variables,
        )
        return self.install("awg-telegram-monitor", text)

    def audit(self, output: str, code: int) -> None:
        (self.dir / "audit.txt").write_text(output, encoding="utf-8")
        (self.dir / "audit.code").write_text(f"{code}\n", encoding="utf-8")

    def sent(self) -> list[str]:
        path = self.dir / "sent.txt"
        if not path.exists():
            return []
        return [part.strip("\n") for part in path.read_text(encoding="utf-8").split("\n---\n") if part.strip()]

    def test_one_off_failure_raises_no_alarm(self) -> None:
        # На рабочем каскаде проверка DNS через прокси не прошла один раз и через
        # 20 секунд прошла. Тревога на каждый такой сбой обесценила бы уведомления.
        script = self.script()
        self.audit("OK   UFW активен\n", 0)
        self.execute(script)
        self.audit("FAIL прослушивание российского DoH\n", 1)
        self.execute(script)
        self.audit("OK   UFW активен\n", 0)
        self.execute(script)
        self.assertEqual(self.sent(), [])
        self.assertFalse((self.dir / "state" / "failed-since").exists())
        self.assertEqual((self.dir / "state" / "status").read_text(encoding="utf-8"), "healthy\n")

    def test_lasting_failure_is_reported_once_and_then_the_recovery(self) -> None:
        script = self.script()
        self.audit("OK   UFW активен\n", 0)
        self.execute(script)
        self.audit("FAIL служба dnsmasq\n", 1)
        self.execute(script)
        self.assertEqual(self.sent(), [])
        # Ошибка держится дольше срока, за который её устранило бы самовосстановление.
        (self.dir / "state" / "failed-since").write_text("1000\n", encoding="utf-8")
        self.execute(script)
        self.execute(script)
        self.assertEqual(self.sent(), ["AWG ENTRY: проверка состояния не пройдена\nFAIL служба dnsmasq"])
        self.audit("OK   UFW активен\n", 0)
        self.execute(script)
        self.assertEqual(self.sent()[-1], "AWG ENTRY: состояние восстановлено")

    def test_reboot_message_waits_for_the_services_to_start(self) -> None:
        script = self.script()
        state = self.dir / "state"
        self.audit("OK   UFW активен\n", 0)
        self.execute(script)
        (state / "boot-id").write_text("previous-boot\n", encoding="utf-8")
        # Первая проверка после загрузки: служба ещё не поднялась.
        self.audit("FAIL служба sing-box\n", 1)
        self.execute(script)
        self.assertEqual(self.sent(), [])
        self.audit("OK   UFW активен\n", 0)
        self.execute(script)
        self.assertEqual(self.sent(), ["AWG ENTRY: сервер перезапущен; состояние исправно"])

    def test_label_marks_the_cascade_in_every_message(self) -> None:
        script = self.script(awg_telegram_label="VK", awg_telegram_monitor_fail_delay=0)
        self.audit("FAIL служба dnsmasq\n", 1)
        self.execute(script)
        self.assertEqual(self.sent(), ["[VK] AWG ENTRY: проверка состояния не пройдена\nFAIL служба dnsmasq"])
        result = self.execute(script, "--notify", "AWG ENTRY: самовосстановление\nВосстановлено: служба dnsmasq")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.sent()[-1], "[VK] AWG ENTRY: самовосстановление\nВосстановлено: служба dnsmasq")

    def test_check_tells_delivery_from_failure_and_from_no_setup(self) -> None:
        script = self.script()
        self.assertEqual(self.execute(script, "--check").returncode, 0)
        self.assertEqual(self.sent(), [])  # проверка ничего не отправляет
        (self.dir / "curl-fails").write_text("", encoding="utf-8")
        self.assertEqual(self.execute(script, "--check").returncode, 1)
        # Код 3 - не настроено: отличается и от доставки, и от отказа API.
        self.assertEqual(self.execute(self.script(configured=False), "--check").returncode, 3)

    def test_ready_message_without_setup_is_not_counted_as_sent(self) -> None:
        # Служба самовосстановления считала сообщение доставленным и не повторяла
        # его, хотя Telegram не был настроен или хранилище секретов было закрыто.
        script = self.script(configured=False)
        result = self.execute(script, "--notify", "AWG ENTRY: самовосстановление не устранило ошибку")
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.sent(), [])
        # Плановый запуск без настройки по-прежнему тихо завершается.
        self.assertEqual(self.execute(script).returncode, 0)

    def monitor(self, audit_output: str, audit_code: int) -> str:
        """Запустить мониторинг и вернуть текст, переданный в Telegram."""
        env_file = self.dir / "telegram.env"
        env_file.write_text("TELEGRAM_BOT_TOKEN=123456:test-token-value\nTELEGRAM_CHAT_ID=1\n", encoding="utf-8")
        audit = self.dir / "server-audit"
        audit.write_text(
            "#!/usr/bin/env bash\n" f"cat {shlex.quote(str(self.dir / 'audit.txt'))}\nexit {audit_code}\n",
            encoding="utf-8",
        )
        audit.chmod(0o755)
        (self.dir / "audit.txt").write_text(audit_output, encoding="utf-8")
        curl = self.fakebin / "curl"
        curl.write_text(
            "#!/usr/bin/env bash\n"
            "cat >/dev/null\n"
            'for argument in "$@"; do\n'
            f'    [[ "$argument" != text=* ]] || printf \'%s\' "${{argument#text=}}" >{shlex.quote(str(self.dir / "sent.txt"))}\n'
            "done\n",
            encoding="utf-8",
        )
        curl.chmod(0o755)
        text = render(
            "telegram-monitor.sh.j2",
            awg_telegram_monitor_env_path=str(env_file),
            awg_telegram_monitor_state_dir=str(self.dir / "state"),
            awg_node_role="entry",
            entry_ru_proxy_enabled=False,
            awg_server_audit_path=str(audit),
            awg_telegram_monitor_fail_delay=0,
        )
        result = self.execute(self.install("awg-telegram-monitor", text))
        self.assertEqual(result.returncode, 0, result.stderr)
        return (self.dir / "sent.txt").read_text(encoding="utf-8")

    def test_reason_starts_on_its_own_line(self) -> None:
        # В двойных кавычках запись \n остаётся двумя символами: Telegram показывал
        # "не пройдена\nFAIL ..." одной строкой с обратной косой чертой.
        sent = self.monitor("OK   UFW активен\nFAIL служба dnsmasq\nFAIL служба Unbound\n", 1)
        self.assertEqual(
            sent.splitlines(),
            ["AWG ENTRY: проверка состояния не пройдена", "FAIL служба dnsmasq", "FAIL служба Unbound"],
        )
        self.assertNotIn("\\n", sent)

    # Отчёт сильно неисправного сервера: строки FAIL в начале, затем сотни
    # килобайт. printf писал отчёт в канал блоками, а awk выходил на восьмой
    # строке FAIL: printf получал SIGPIPE, pipefail и errexit останавливали
    # мониторинг, и сообщение об отказе не уходило.
    LONG_TAIL = "".join(f"OK   проверка номер {number} пройдена, подробности в awg-health --strict\n"
                        for number in range(4000))

    def test_long_failed_report_still_sends_the_alarm(self) -> None:
        failures = "".join(f"FAIL служба номер {number}\n" for number in range(20))
        sent = self.monitor(failures + self.LONG_TAIL, 1)
        self.assertEqual(
            sent.splitlines(),
            ["AWG ENTRY: проверка состояния не пройдена"] + [f"FAIL служба номер {n}" for n in range(8)],
        )

    def test_long_healthy_report_still_reports_a_foreign_root_key(self) -> None:
        warning = "WARN root authorized_keys содержит посторонний ключ SHA256:example"
        sent = self.monitor(warning + "\n" + self.LONG_TAIL + warning + "\n", 0)
        self.assertIn(warning, sent)
        self.assertEqual(sent.count("WARN root authorized_keys"), 1, "одна строка - первая найденная")

    def test_template_has_no_literal_backslash_n_in_messages(self) -> None:
        text = (TEMPLATES / "telegram-monitor.sh.j2").read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.lstrip().startswith(("message=", "reason=\"${", "reason='")):
                self.assertNotIn("\\n", line, line)


class PipelineTests(unittest.TestCase):
    """Проверки не обрывают чтение конвейера: при pipefail это давало ложный отказ."""

    def test_status_and_watchdog_read_the_whole_output(self) -> None:
        watchdog = ROOT / "roles" / "entry_watchdog" / "templates" / "awg-ru-proxy-watch.sh.j2"
        for path in (TEMPLATES / "dns-status.sh.j2", watchdog):
            code = "\n".join(
                line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#")
            )
            self.assertNotRegex(code, r"\|\s*\n?\s*grep -[A-Za-z]*q", path.name)


HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
AUDIT = TEMPLATES / "server-audit.sh.j2"


def shell_function(path: Path, name: str) -> str:
    """Текст функции из шаблона; подстановки Jinja заменяются числом 1000."""
    import re

    text = path.read_text(encoding="utf-8")
    start = text.index(f"{name}() {{")
    source = text[start:text.index("\n}\n", start) + 3]
    return re.sub(r"\{\{[^}]*\}\}", "1000", source)


class CheckRunnerTests(CommandCase):
    """Проверки вида "команда | grep -q" не дают ложный отказ под pipefail."""

    # seq пишет много строк, grep -q выходит после первой: seq получает SIGPIPE.
    NOISY = "noisy() { seq 1 400000 | grep -q '^1$'; }\n"

    def run_script(self, body: str) -> str:
        script = self.dir / "probe.sh"
        script.write_text("#!/usr/bin/env bash\nset -Eeuo pipefail\n" + body, encoding="utf-8")
        result = self.execute(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_pipeline_without_the_runner_fails_under_pipefail(self) -> None:
        # Контроль: именно этот отказ и устраняет обёртка проверок.
        output = self.run_script(self.NOISY + "if noisy; then echo PASS; else echo FAIL; fi\n")
        self.assertEqual(output, "FAIL\n")

    def test_health_runner_takes_the_result_of_the_last_command(self) -> None:
        output = self.run_script(
            'check_passed() { echo "PASS $1"; }\ncheck_failed() { echo "FAIL $2"; }\nhealth_hint() { :; }\n'
            + shell_function(HEALTH, "run_check")
            + self.NOISY
            + "absent() { seq 1 400000 | grep -q 'нет такой строки'; }\n"
            "run_check FAIL 'найдено' noisy\nrun_check FAIL 'не найдено' absent\n"
            "[[ -o pipefail ]] && echo 'pipefail включён'\n"
        )
        self.assertEqual(output, "PASS найдено\nFAIL не найдено\npipefail включён\n")

    def test_audit_names_failures_of_a_badly_broken_server(self) -> None:
        # На сильно неисправном сервере (например, после загрузки без открытого
        # хранилища секретов) awg-health даёт десятки строк FAIL. head закрывал
        # канал после пятой, awk получал SIGPIPE, и pipefail останавливал
        # server-audit на первой проверке: ни отчёта, ни сообщения в Telegram.
        rows = "".join(f"FAIL\tслужба номер {number} не работает, проверьте журнал\tподсказка\n"
                       for number in range(6000))
        health = self.dir / "awg-health"
        health.write_text(
            "#!/usr/bin/env bash\n"
            f"cat >\"$KALIMERA_REPORT_RESULTS\" <<'EOF'\n{rows}EOF\n"
            "exit 1\n",
            encoding="utf-8",
        )
        health.chmod(0o755)
        text = AUDIT.read_text(encoding="utf-8")
        start = text.index("record_health() {")
        function = text[start:text.index("\n}\n", start) + 3]
        function = function.replace("{{ awg_health_script_path | quote }}", shlex.quote(str(health)))
        function = function.replace("/run/", f"{self.run_dir}/")
        self.assertNotIn("{{", function)
        output = self.run_script(
            "quiet=false\n"
            "audit_passed() { echo \"PASS $1\"; }\n"
            "audit_failed() { echo \"$1 $2\"; }\n"
            + function
            + "record_health\necho 'аудит продолжается'\n"
        )
        self.assertEqual(
            output,
            "FAIL строгая проверка роли сервера: "
            + "; ".join(f"служба номер {n} не работает, проверьте журнал" for n in range(5))
            + "\nаудит продолжается\n",
        )

    def test_audit_runner_takes_the_result_of_the_last_command(self) -> None:
        output = self.run_script(
            shell_function(AUDIT, "audit_probe")
            + self.NOISY
            + "if audit_probe noisy; then echo PASS; else echo FAIL; fi\n"
            "if audit_probe false; then echo PASS; else echo FAIL; fi\n"
            "[[ -o pipefail ]] && echo 'pipefail включён'\n"
        )
        self.assertEqual(output, "PASS\nFAIL\npipefail включён\n")


class HealthProbeTests(CommandCase):
    def verdict(self, function: str, call: str, tool: str, tool_body: str) -> str:
        fake = self.fakebin / tool
        fake.write_text("#!/usr/bin/env bash\n" + tool_body, encoding="utf-8")
        fake.chmod(0o755)
        script = self.dir / "probe.sh"
        script.write_text(
            "#!/usr/bin/env bash\nset -Eeuo pipefail\n"
            + shell_function(HEALTH, function)
            + f"\nif {call}; then echo PASS; else echo FAIL; fi\n",
            encoding="utf-8",
        )
        result = self.execute(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_dns_check_needs_an_address_not_just_an_answer(self) -> None:
        # dig возвращает 0 и при SERVFAIL: прежняя проверка "dig ... A" проходила,
        # когда резолвер отвечал ошибкой на каждый запрос.
        arguments = shlex.quote(str(self.dir / "dig-arguments.txt"))
        record = f'printf \'%s\\n\' "$*" >{arguments}\n'
        self.assertEqual(
            self.verdict("dns_resolves_a", "dns_resolves_a 127.0.0.1 example.com 5353", "dig", record + "echo 93.184.216.34\n"),
            "PASS",
        )
        self.assertIn("@127.0.0.1 -p 5353 example.com A", (self.dir / "dig-arguments.txt").read_text(encoding="utf-8"))
        self.assertEqual(
            self.verdict("dns_resolves_a", "dns_resolves_a 10.66.0.1 example.com", "dig", record + "echo 93.184.216.34\n"),
            "PASS",
        )
        self.assertNotIn(" -p ", (self.dir / "dig-arguments.txt").read_text(encoding="utf-8"))
        # SERVFAIL: dig +short ничего не печатает и завершается успешно.
        self.assertEqual(
            self.verdict("dns_resolves_a", "dns_resolves_a 127.0.0.1 example.com 5353", "dig", "exit 0\n"), "FAIL"
        )

    def counting_dig(self, answers_from: int) -> str:
        """Подставной dig: адрес приходит начиная с попытки answers_from."""
        counter = shlex.quote(str(self.dir / "dig-count"))
        return (
            f'count="$(cat {counter} 2>/dev/null || echo 0)"\n'
            f"count=$((count + 1))\n"
            f'echo "$count" >{counter}\n'
            f"(( count < {answers_from} )) || echo 93.184.216.34\n"
        )

    def test_dns_check_survives_one_lost_answer(self) -> None:
        # Проверка с одной попыткой объявляла отказ DNS из-за единственного
        # потерянного ответа, например сразу после перезапуска резолвера.
        self.fake(self.fakebin / "sleep")
        self.assertEqual(
            self.verdict("dns_resolves_a", "dns_resolves_a 127.0.0.1 example.com 5353", "dig", self.counting_dig(2)),
            "PASS",
        )
        self.assertEqual((self.dir / "dig-count").read_text(encoding="utf-8").strip(), "2")
        self.assertEqual(self.called("sleep"), ["sleep 2"])

    def test_dns_check_fails_after_two_attempts(self) -> None:
        self.fake(self.fakebin / "sleep")
        self.assertEqual(
            self.verdict("dns_resolves_a", "dns_resolves_a 127.0.0.1 example.com 5353", "dig", self.counting_dig(3)),
            "FAIL",
        )
        self.assertEqual((self.dir / "dig-count").read_text(encoding="utf-8").strip(), "2")
        self.assertEqual(self.called("sleep"), ["sleep 2"])

    def test_dns_checks_use_the_strict_probe(self) -> None:
        text = HEALTH.read_text(encoding="utf-8")
        for label in (
            "основной DNS по UDP",
            "клиентский DNS по UDP",
            "DNS мобильных клиентов по UDP",
            "прослушивание российского DoH",
            "рекурсивный DNS EXIT сервера отвечает",
        ):
            line = next(row for row in text.splitlines() if row.strip().startswith(f"check '{label}'"))
            self.assertIn(" dns_resolves_a ", line)

    def test_empty_russian_network_set_is_a_failure(self) -> None:
        # Набор существует, но пуст: все российские назначения молча ушли бы на EXIT.
        header = "Name: ru\nType: hash:net\nNumber of entries: {count}\n"
        populated = "cat <<'EOF'\n" + header.format(count=12345) + "EOF\n"
        empty = "cat <<'EOF'\n" + header.format(count=0) + "EOF\n"
        self.assertEqual(self.verdict("ru_set_is_populated", "ru_set_is_populated", "ipset", populated), "PASS")
        self.assertEqual(self.verdict("ru_set_is_populated", "ru_set_is_populated", "ipset", empty), "FAIL")
        self.assertEqual(self.verdict("ru_set_is_populated", "ru_set_is_populated", "ipset", "exit 1\n"), "FAIL")
        text = HEALTH.read_text(encoding="utf-8")
        self.assertIn("check 'ipset российских сетей' ru_set_is_populated\n", text)


class AuditEnvironmentTests(unittest.TestCase):
    """Аудит по расписанию видит то же, что при запуске администратором.

    Проверено на systemd 255: с ProtectHome=true служба не видит файлы в /root и
    /home, с ProtectKernelModules=true не читается /usr/lib/modules, а при
    ProtectSystem=strict без ReadWritePaths нет записи в /run. Аудит в такой среде
    не проходил на исправном сервере.
    """

    def unit(self, name: str) -> list[str]:
        text = (TEMPLATES / name).read_text(encoding="utf-8")
        return [line for line in text.splitlines() if line and not line.startswith("#")]

    def test_scheduled_audit_can_read_what_it_checks(self) -> None:
        for name in ("server-audit.service.j2", "telegram-monitor.service.j2"):
            with self.subTest(unit=name):
                lines = self.unit(name)
                self.assertIn("ProtectHome=read-only", lines)
                self.assertNotIn("ProtectHome=true", lines)
                self.assertNotIn("ProtectKernelModules=true", lines)
                paths = next(line for line in lines if line.startswith("ReadWritePaths="))
                self.assertIn("/run", paths.split("=", 1)[1].split())
                self.assertIn("ProtectSystem=strict", lines)

    def test_checks_that_need_those_paths_exist(self) -> None:
        # Если проверки изменятся, требования к среде нужно пересмотреть вместе с ними.
        audit = AUDIT.read_text(encoding="utf-8")
        health = HEALTH.read_text(encoding="utf-8")
        self.assertIn("/root/.bash_history", audit)
        self.assertIn("security_root_authorized_keys_path", audit)
        self.assertIn("modprobe -n amneziawg", health)
        self.assertIn("verify", audit)

    def test_ppa_key_check_does_not_depend_on_the_root_home(self) -> None:
        source = shell_function(AUDIT, "ppa_key_isolated")
        self.assertIn('--homedir "$gnupg_home"', source)
        self.assertNotRegex(source, r"\|\s*\n?\s*grep")


class DeployDisruptionTests(unittest.TestCase):
    def test_routing_is_reapplied_not_restarted(self) -> None:
        # Перезапуск службы маршрутизации снимал все правила и вместе с ней
        # перезапускал backend FRONT (Requires=): обновление рвало соединения клиентов.
        for role in ("entry_routing", "entry_watchdog"):
            with self.subTest(role=role):
                handlers = (ROOT / "roles" / role / "handlers" / "main.yml").read_text(encoding="utf-8")
                code = "\n".join(line for line in handlers.splitlines() if not line.lstrip().startswith("#"))
                self.assertIn("state: reloaded", code)
                self.assertNotIn("state: restarted", code)
        backend = (ROOT / "roles" / "front_backend" / "templates" / "front-backend.service.j2").read_text(
            encoding="utf-8"
        )
        self.assertIn("Requires=awg-entry-routing.service", backend)
        unit = (ROOT / "roles" / "entry_routing" / "templates" / "awg-entry-routing.service.j2").read_text(
            encoding="utf-8"
        )
        self.assertIn("ExecReload={{ entry_routing_script_path }} apply", unit)


class UfwFingerprintTests(unittest.TestCase):
    def test_awg_old_writes_the_fingerprint_that_health_and_deploy_compare(self) -> None:
        # awg-old считал отпечаток по "ufw status numbered": он не совпадал с тем, что
        # сверяют awg-health и роль security, и следующий deploy пересобирал все правила.
        fail2ban_filter = "'/#[[:space:]]+by Fail2Ban after [0-9]+ attempts against sshd[[:space:]]*$/d'"
        awg_old = (TEMPLATES / "awg-old.sh.j2").read_text(encoding="utf-8")
        health = HEALTH.read_text(encoding="utf-8")
        security = (ROOT / "roles" / "security" / "tasks" / "main.yml").read_text(encoding="utf-8")
        for name, text in (("awg-old", awg_old), ("awg-health", health), ("security", security)):
            with self.subTest(source=name):
                self.assertIn(fail2ban_filter, text)
                self.assertRegex(text, r"LC_ALL=C (/usr/local/sbin/)?ufw status \|")
        code = "\n".join(line for line in awg_old.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotIn("ufw status numbered", code)


class KernelGuardTests(CommandCase):
    def test_kernel_list_is_separated_by_comma_and_space(self) -> None:
        text = (TEMPLATES / "awg-kernel-guard.sh.j2").read_text(encoding="utf-8")
        tail = text[text.index('kernel_list="$('):]
        script = self.dir / "list.sh"
        script.write_text(
            "#!/usr/bin/env bash\nset -Eeuo pipefail\nkernels=(6.8.0-87-generic 6.8.0-88-generic)\n" + tail,
            encoding="utf-8",
        )
        result = self.execute(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "AmneziaWG готов для ядер: 6.8.0-87-generic, 6.8.0-88-generic.\n")


if __name__ == "__main__":
    unittest.main()
