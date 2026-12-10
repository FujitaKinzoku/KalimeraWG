"""Проверка российского прокси по нескольким адресам.

Повод: на рабочем каскаде исправный прокси был признан отказавшим. Проверочный
адрес по умолчанию стоит за Cloudflare, а из сети, через которую выходил прокси,
соединения с Cloudflare не устанавливались. Теперь прокси исправен, если через
него ответил хотя бы один из нескольких адресов у разных хостеров.

Заодно: ru-proxy status называет одну причину отключения, а не две.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from test_command_messages import CommandCase, render

ROOT = Path(__file__).parents[1]
WATCHDOG = ROOT / "roles" / "entry_watchdog" / "templates" / "awg-ru-proxy-watch.sh.j2"
CAPABILITY = ROOT / "roles" / "operations" / "files" / "ru-proxy-capability.py"
SPEC = importlib.util.spec_from_file_location("ru_proxy_capability_probe", CAPABILITY)
capability = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(capability)

URLS = ["https://first.example/ip", "https://second.example/ip", "https://third.example/ip"]

FAKE_CURL = """#!/usr/bin/env bash
state={state}
printf 'curl %s\\n' "$*" >>"$state/calls.log"
url="${{@: -1}}"
good="$(cat "$state/good.txt" 2>/dev/null || true)"
if [[ -n "$good" && "$url" == *"$good"* ]]; then
    cat "$state/answer.txt"
    exit 0
fi
exit 28
"""


class CapabilityTests(unittest.TestCase):
    def probe(self, outcomes: dict[str, object], urls: list[str] = URLS, expected: str = "") -> tuple[object, list[str]]:
        asked: list[str] = []

        def one(_config, url, _expected="", _timeout=0):
            asked.append(url)
            outcome = outcomes[url]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        with mock.patch.object(capability, "tcp_https_probe", side_effect=one):
            try:
                return capability.tcp_https_probe_any(Path("config.json"), urls, expected), asked
            except Exception as error:  # noqa: BLE001 - тест сам различает виды ошибок
                return error, asked

    def test_one_answer_is_enough_and_later_addresses_are_not_asked(self) -> None:
        result, asked = self.probe({
            URLS[0]: socket.timeout("The handshake operation timed out"),
            URLS[1]: "203.0.113.9",
            URLS[2]: "203.0.113.9",
        })
        self.assertEqual(result, "203.0.113.9")
        self.assertEqual(asked, URLS[:2])

    def test_silence_of_every_address_names_each_of_them(self) -> None:
        result, asked = self.probe({
            URLS[0]: socket.timeout("timed out"),
            URLS[1]: RuntimeError("HTTPS-проверка вернула код 503"),
            URLS[2]: socket.gaierror(-3, "Temporary failure in name resolution"),
        })
        self.assertIsInstance(result, RuntimeError)
        self.assertEqual(asked, URLS)
        text = str(result)
        self.assertIn("не ответил ни один из 3 проверочных адресов", text)
        for host in ("first.example", "second.example", "third.example"):
            self.assertIn(host, text)

    def test_single_address_keeps_its_own_error_and_exit_code(self) -> None:
        failure = socket.gaierror(-3, "Temporary failure in name resolution")
        result, _asked = self.probe({URLS[0]: failure}, urls=URLS[:1])
        self.assertIs(result, failure)

    def test_refused_credentials_and_a_wrong_address_are_reported_at_once(self) -> None:
        # Другой проверочный адрес ни того, ни другого не изменит.
        for failure in (
            PermissionError("SOCKS5 отклонил имя пользователя или пароль"),
            capability.ExpectedAddressMismatch("внешний IP SOCKS5 не совпадает с ожидаемым"),
        ):
            with self.subTest(failure=type(failure).__name__):
                result, asked = self.probe({URLS[0]: failure, URLS[1]: "203.0.113.9", URLS[2]: "203.0.113.9"})
                self.assertIs(result, failure)
                self.assertEqual(asked, URLS[:1])

    def test_command_line_takes_several_addresses(self) -> None:
        seen: list[list[str]] = []
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text('{"outbounds": []}', encoding="utf-8")
            argv = ["ru-proxy-capability", "--config", str(config)]
            for url in URLS:
                argv += ["--tcp-probe-url", url]
            with mock.patch.object(capability, "udp_supported", return_value=True), \
                    mock.patch.object(
                        capability, "tcp_https_probe_any",
                        side_effect=lambda _config, urls, _expected: seen.append(list(urls)) or "203.0.113.9",
                    ), mock.patch.object(sys, "argv", argv), mock.patch("builtins.print"):
                self.assertEqual(capability.main(), 0)
        self.assertEqual(seen, [URLS])

    def test_address_in_quotes_is_accepted(self) -> None:
        source = CAPABILITY.read_text(encoding="utf-8")
        # "replace": ответ не из ASCII - неудача этого адреса, а не ошибка настройки,
        # и проверка переходит к следующему адресу.
        self.assertIn("""body.decode("ascii", "replace").strip().strip('"')""", source)


class WatchdogProbeTests(unittest.TestCase):
    """Часть сторожа, которая опрашивает проверочные адреса, с подставным curl."""

    def setUp(self) -> None:
        if os.name == "nt":
            self.skipTest("нужен bash на Linux")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        template = WATCHDOG.read_text(encoding="utf-8")
        start = template.index("probe_ok=false\n")
        self.block = template[start:template.index('success_file="$STATE_DIR/success.count"')]
        self.block = self.block.replace("{{ sing_box_service_name | quote }}", "sing-box.service")
        self.assertNotIn("{{", self.block)
        self.assertNotIn("{#", self.block)

    def run_block(self, good: str, answer: str, expected: str = "") -> tuple[str, list[str]]:
        calls = self.dir / "calls.log"
        calls.write_text("", encoding="utf-8")
        script = f"""set -Eeuo pipefail
PROXY_IF=tun-ru
CONNECT_TIMEOUT=7
MAX_TIME=15
EXPECTED_IP={shlex.quote(expected)}
STATE_DIR={shlex.quote(str(self.dir))}
readonly -a PROBE_URLS=({' '.join(shlex.quote(url) for url in URLS)})
systemctl() {{ return 0; }}
ip() {{ return 0; }}
curl() {{
    printf '%s\\n' "$*" >>{shlex.quote(str(calls))}
    local url="${{@: -1}}"
    if [[ -n {shlex.quote(good)} && "$url" == *{shlex.quote(good)}* ]]; then
        printf '%s' {shlex.quote(answer)}
        return 0
    fi
    return 28
}}
{self.block}
printf 'ok=%s ip=%s\\n' "$probe_ok" "$probe_ip"
"""
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip(), calls.read_text(encoding="utf-8").splitlines()

    def test_second_address_answers_when_the_first_is_silent(self) -> None:
        # Ответ в кавычках, как у службы, отдающей адрес строкой JSON.
        output, calls = self.run_block("second.example", '"203.0.113.9"')
        self.assertEqual(output, "ok=true ip=203.0.113.9")
        # Запасные адреса спрашиваются одновременно: неисправный прокси не
        # растягивает проверку на время каждого из них по очереди.
        self.assertEqual(len(calls), 3)
        self.assertIn("--connect-timeout 7 --max-time 15 https://first.example/ip", calls[0])
        # Запасным адресам времени меньше.
        fallbacks = sorted(line.split("--connect-timeout ", 1)[1] for line in calls[1:])
        self.assertEqual(fallbacks, [
            "5 --max-time 8 https://second.example/ip",
            "5 --max-time 8 https://third.example/ip",
        ])
        self.assertEqual((self.dir / "probe.url").read_text(encoding="utf-8"), URLS[1] + "\n")
        self.assertEqual(list(self.dir.glob("probe.??????")), [], "временный каталог убран")

    def test_after_a_failed_check_all_addresses_are_asked_at_once(self) -> None:
        # Сторож считает неудачные проверки, а не секунды: вторая и следующие
        # проверки неисправного прокси длятся столько же, сколько с одним адресом.
        (self.dir / "failure.count").write_text("1\n", encoding="utf-8")
        output, calls = self.run_block("", "")
        self.assertEqual(output, "ok=false ip=")
        self.assertEqual(len(calls), 3)
        for line in calls:
            self.assertIn("--connect-timeout 7 --max-time 15 https://", line)
        output, _calls = self.run_block("third.example", "203.0.113.9")
        self.assertEqual(output, "ok=true ip=203.0.113.9")

    def test_address_that_answered_last_time_is_asked_first(self) -> None:
        self.run_block("second.example", "203.0.113.9")
        output, calls = self.run_block("second.example", "203.0.113.9")
        self.assertEqual(output, "ok=true ip=203.0.113.9")
        self.assertEqual(len(calls), 1)
        self.assertIn("--connect-timeout 7 --max-time 15 https://second.example/ip", calls[0])

    def test_silence_of_every_address_is_a_failed_check(self) -> None:
        output, calls = self.run_block("", "")
        self.assertEqual(output, "ok=false ip=")
        self.assertEqual(len(calls), 3)
        self.assertFalse((self.dir / "probe.url").exists())

    def test_wrong_exit_address_fails_at_once(self) -> None:
        output, calls = self.run_block("first.example", "203.0.113.9", expected="198.51.100.4")
        self.assertEqual(output, "ok=false ip=203.0.113.9")
        self.assertEqual(len(calls), 1)

    def test_expected_exit_address_passes(self) -> None:
        output, _calls = self.run_block("first.example", "203.0.113.9", expected="203.0.113.9")
        self.assertEqual(output, "ok=true ip=203.0.113.9")


class ProxyCommandTests(CommandCase):
    tools = ("systemctl", "ru-proxy-capability")

    def script(self) -> Path:
        self.manual = self.dir / "state" / "proxy.manual-off"
        self.flag = self.dir / "state" / "proxy.disabled"
        (self.fakebin / "curl").write_text(FAKE_CURL.format(state=shlex.quote(str(self.dir))), encoding="utf-8")
        (self.fakebin / "curl").chmod(0o755)
        text = render(
            "ru-proxy.sh.j2",
            entry_ru_proxy_enabled=True,
            entry_ru_proxy_scope="selected",
            entry_ru_proxy_disabled_flag=str(self.flag),
            entry_ru_proxy_manual_disabled_flag=str(self.manual),
            entry_routing_script_path=str(self.fake(self.dir / "awg-entry-routing")),
            awg_dns_policy_path=str(self.fake(self.dir / "awg-dns-policy")),
            entry_ru_proxy_capability_path=str(self.fakebin / "ru-proxy-capability"),
            entry_ru_proxy_watch_state_dir=str(self.dir / "watch"),
            entry_ru_proxy_watch_timer_name="awg-ru-proxy-watch.timer",
            entry_ru_proxy_watch_service_name="awg-ru-proxy-watch.service",
            entry_ru_proxy_interface="tun-ru",
            entry_ru_proxy_connect_timeout=7,
            entry_ru_proxy_max_probe_time=15,
            entry_ru_proxy_probe_url=URLS[0],
            entry_ru_proxy_probe_fallback_urls=URLS[1:],
            entry_ru_proxy_udp_mode_path=str(self.dir / "state" / "proxy-udp.mode"),
            sing_box_config_path=str(self.dir / "config.json"),
            sing_box_runtime_override_path=str(self.dir / "override.json"),
        )
        (self.dir / "state").mkdir(exist_ok=True)
        return self.install("ru-proxy", text)

    def test_switching_on_passes_when_only_a_spare_address_answers(self) -> None:
        script = self.script()
        (self.dir / "good.txt").write_text("third.example", encoding="utf-8")
        (self.dir / "answer.txt").write_text("203.0.113.9", encoding="utf-8")
        result = self.execute(script, "on")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "RU-прокси включён; сквозная проверка TCP/HTTPS пройдена.\n")
        self.assertFalse(self.flag.exists())
        asked = [line.rsplit(" ", 1)[1] for line in self.called("curl")]
        self.assertEqual(asked, URLS)
        # Проверка самого SOCKS5 получает те же три адреса.
        check = self.called("ru-proxy-capability")[0]
        self.assertEqual([word for word in check.split() if word.startswith("https://")], URLS)
        self.assertEqual(check.count("--tcp-probe-url"), 3)

    def test_switching_on_fails_open_when_no_address_answers(self) -> None:
        script = self.script()
        result = self.execute(script, "on")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Активирован fail-open через ENTRY", result.stderr)
        self.assertTrue(self.flag.exists())
        self.assertEqual(len(self.called("curl")), 3)

    def test_status_names_one_cause(self) -> None:
        script = self.script()
        self.flag.write_text("", encoding="utf-8")
        output = self.execute(script, "status").stdout
        self.assertEqual([line for line in output.splitlines() if line.startswith("Причина")],
                         ["Причина: автоматический fail-open"])
        # Прокси выключили вручную, а отметка сторожа осталась с прежних времён.
        self.manual.write_text("", encoding="utf-8")
        output = self.execute(script, "status").stdout
        self.assertEqual([line for line in output.splitlines() if line.startswith("Причина")],
                         ["Причина: ручное отключение"])


class WiringTests(unittest.TestCase):
    def test_spare_addresses_are_defined_where_the_scripts_are_installed(self) -> None:
        for role in ("operations", "entry_watchdog"):
            defaults = yaml.safe_load((ROOT / "roles" / role / "defaults" / "main.yml").read_text(encoding="utf-8"))
            urls = defaults["entry_ru_proxy_probe_fallback_urls"]
            with self.subTest(role=role):
                self.assertGreaterEqual(len(urls), 2)
                for url in urls:
                    self.assertRegex(url, r"^https://[^ ]+$")
                # Запасные адреса - у других хостеров, не за Cloudflare, как основной.
                self.assertNotIn("ipify", " ".join(urls))

    def test_every_script_asks_the_primary_address_and_the_spares(self) -> None:
        expression = (
            "([entry_ru_proxy_probe_url] + (entry_ru_proxy_probe_fallback_urls | default([]))) | unique"
        )
        for path in (
            WATCHDOG,
            ROOT / "roles" / "operations" / "templates" / "ru-proxy.sh.j2",
            ROOT / "roles" / "operations" / "templates" / "ru-proxy-set.sh.j2",
        ):
            text = path.read_text(encoding="utf-8")
            with self.subTest(template=path.name):
                self.assertIn(expression, text)
                # «${#массив[@]}» в шаблоне Jinja открыл бы комментарий.
                self.assertNotIn("${#", text)

    def test_installer_tries_the_spare_addresses_too(self) -> None:
        from test_standby_exit import deploy

        asked: list[str] = []

        def answer(_curl, _host, _port, _user, _password, url):
            asked.append(url)
            return "203.0.113.9" if "yandex" in url else None

        with mock.patch.object(deploy.shutil, "which", return_value="/usr/bin/curl"), \
                mock.patch.object(deploy, "socks5_probe_answer", side_effect=answer):
            self.assertEqual(deploy.probe_socks5_proxy("proxy.example", 1080, "", ""), "203.0.113.9")
        self.assertEqual(asked, list(deploy.SOCKS5_PROBE_URLS[:2]))
        self.assertGreaterEqual(len(deploy.SOCKS5_PROBE_URLS), 3)

    def test_installer_accepts_an_address_in_quotes(self) -> None:
        from test_standby_exit import deploy

        done = subprocess.CompletedProcess(["curl"], 0, '"203.0.113.9"\n', "")
        with mock.patch.object(deploy.subprocess, "run", return_value=done):
            self.assertEqual(
                deploy.socks5_probe_answer("/usr/bin/curl", "proxy.example", 1080, "", "", "https://x.example"),
                "203.0.113.9",
            )


if __name__ == "__main__":
    unittest.main()
