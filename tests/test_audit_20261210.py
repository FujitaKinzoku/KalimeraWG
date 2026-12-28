"""Регрессионные тесты аудита изменений после v3.11.0 (2026-12-10).

Каждый тест воспроизводит найденную ошибку: на коде до исправления он не
проходит. Номера в названиях классов - номера находок аудита.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import test_client_direct as cd_base
import test_exit_warp as warp_base
import test_proxy_refusals as refusals_base
import test_ru_dot_dns as dns_base
import test_selective_proxy as proxy_base
import test_soax_auto as soax_base
from test_cold_standby import ColdCase
from test_standby_exit import PRIMARY, STANDBY, selector

ROOT = Path(__file__).parents[1]
deploy = soax_base.deploy
soax = soax_base.soax
refusals = refusals_base.refusals
warp = warp_base.warp
PACKAGE = soax_base.PACKAGE
OTHER_PACKAGE = soax_base.OTHER_PACKAGE


def quiet(function, *args, **kwargs):
    """Вызов без вывода на экран: тесту нужен только результат."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return function(*args, **kwargs)


class SoaxApiValuesAreCheckedLikeTypedOnes(unittest.TestCase):
    """D1. Пароль и название пакета из ответа API SOAX - не шаблон Ansible."""

    def test_package_password_with_a_template_marker_is_refused(self) -> None:
        for password in ("pa{{ lookup('pipe','id') }}ss", "pa{%ss", "pa{#ss"):
            with self.subTest(password=password):
                # Пробелов нет: прежняя проверка такой пароль принимала.
                compact = password.replace(" ", "")
                self.assertTrue(deploy.soax_password_ok(compact))
                with self.assertRaises(SystemExit) as stopped:
                    quiet(deploy.soax_session_password, compact, {}, "")
                self.assertIn("шаблона", str(stopped.exception))

    def test_ordinary_package_password_is_still_taken(self) -> None:
        self.assertEqual(quiet(deploy.soax_session_password, "Abc-123_x{y}", {}, ""), "Abc-123_x{y}")

    def test_package_named_like_a_template_is_never_a_leftover(self) -> None:
        packages = [
            {"id": OTHER_PACKAGE, "name": "kalimera-test1-{{lookup('pipe','id')}}"},
            {"id": "00000000-0000-4000-8000-0000000000aa", "name": "kalimera-test1-kwabcdefghij"},
            {"id": PACKAGE, "name": "kalimera-test1-kwsourcepack"},
        ]
        found = deploy.soax_leftover_packages(packages, "test1", PACKAGE)
        self.assertEqual([item["name"] for item in found], ["kalimera-test1-kwabcdefghij"])
        own, kind = deploy.soax_find_own_package(packages[:1] + packages[2:], "test1", "", PACKAGE)
        self.assertEqual((own, kind), (None, ""))


class SilentGateway:
    """Шлюз, который принимает соединение TCP и дальше ведёт себя заданным образом."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                connection, _address = self.sock.accept()
            except OSError:
                return
            try:
                if self.mode == "silent":
                    time.sleep(1.5)
                elif self.mode in ("closes_after_credentials", "silent_after_credentials"):
                    connection.recv(3)
                    connection.sendall(b"\x05\x02")
                    connection.recv(600)
                    if self.mode == "silent_after_credentials":
                        time.sleep(1.5)
            finally:
                connection.close()

    def close(self) -> None:
        self.sock.close()


class SoaxProbeNamesTheFailingSide(unittest.TestCase):
    """S1. «Вход принят» - только после ответа шлюза на имя и пароль."""

    def kind(self, mode: str) -> dict:
        gateway = SilentGateway(mode)
        self.addCleanup(gateway.close)
        login = {"server": "127.0.0.1", "port": gateway.port, "username": "stateful-kwtest123", "password": "wrong"}
        return soax.probe_session(login, "checker.soax.com", 0.5)

    def test_gateway_that_does_not_answer_is_not_a_node_failure(self) -> None:
        cases = {
            "closes_at_once": "gateway",
            "silent": "gateway",
            "closes_after_credentials": "auth",
            "silent_after_credentials": "gateway",
        }
        for mode, expected in cases.items():
            with self.subTest(mode=mode):
                result = self.kind(mode)
                self.assertFalse(result["ok"])
                self.assertEqual(result["kind"], expected)
                # Такой вход не считается принятым: ни при выключении
                # автонастройки, ни при выборе входа для sing-box.
                self.assertEqual(soax.login_rank(result), 0)


class SoaxRepairSteps(soax_base.SoaxCase):
    """S2, S3. Шаг починки засчитывается, только если он состоялся."""

    def setUp(self) -> None:
        super().setUp()
        self.cycle(self.now)
        self.clock = self.now

    def tick(self, seconds: int = 30) -> dict:
        self.clock += seconds
        return self.cycle(self.clock, self.failing(self.clock))

    def test_rotation_that_failed_on_the_api_side_is_asked_again(self) -> None:
        for status in (500, 429):
            with self.subTest(status=status):
                self.fake.fail_rotate = status
                state = self.tick()
                self.assertIsNone(state["rotated_level"])
                self.fake.fail_rotate = None
                state = self.tick()
                # Раньше вторая проверка расширяла сессию, так и не попросив новый адрес.
                self.assertEqual(state["last_action"]["kind"], "rotate")
                self.assertEqual(state["level"], 0)
                self.assertEqual(self.level_of_fake(), 0)
                # К следующему проходу сессия снова исправна.
                self.cycle(self.clock + 30)
                self.clock += 600

    def test_widest_level_does_not_start_its_wait_after_a_failed_request(self) -> None:
        self.fake.only()["ruleset"].update({"region": None, "city": None, "isp": None})
        self.cycle(self.clock)
        self.fake.fail_rotate = 500
        state = self.tick()
        self.assertIsNone(state["exhausted_rotate_at"])

    def test_return_attempt_is_not_postponed_by_an_api_failure(self) -> None:
        self.cfg = self.config(upgrade_after=3600)
        self.fake = soax_base.FakeSoax()
        for folder in ("run", "lib"):
            for path in self.dir.joinpath(folder).glob("*.json"):
                path.unlink()
        self.fake.no_nodes = {soax_base.LEVELS[0], soax_base.LEVELS[1]}
        self.cycle(self.now)
        self.fake.no_nodes = set()
        self.fake.patch_errors = [(500, "Internal error")]
        self.cycle(self.now + 3600)
        state = self.cycle(self.now + 3630)
        # Раньше один ответ 500 откладывал возврат на весь срок upgrade_after.
        self.assertEqual(state["level"], 0)

    def test_broadening_continues_where_the_call_budget_ended(self) -> None:
        cities = [{"code": code, "isps": ["mts", "beeline"]} for code in ("moscow", "zelenograd", "khimki")]
        self.cfg = self.config(cities=cities, isps=[])
        self.fake = soax_base.FakeSoax()
        for folder in ("run", "lib"):
            for path in self.dir.joinpath(folder).glob("*.json"):
                path.unlink()
        chain = soax.build_chain(self.cfg)
        self.assertGreater(len(chain), 10)
        places = [tuple(level[field] for field in ("region", "city", "isp")) for level in chain]
        self.cycle(self.now)
        # SOAX отказывает на каждом уровне, кроме последнего («любой адрес страны»).
        self.fake.invalid = set(places[1:-1])
        state = {}
        for _ in range(8):
            state = self.tick()
            if state["level"] == len(chain) - 1:
                break
        # Раньше каждая проверка начинала перебор заново и до последнего уровня не доходила.
        self.assertEqual(state["level"], len(chain) - 1)


class WarpTriesTheOtherProtocolAfterADay(warp_base.MasqueCase):
    """W1. Сутки на прямом выходе не отменяют пробу другого протокола."""

    def test_masque_is_tried_after_25_hours_on_the_direct_exit(self) -> None:
        self.server.handshake_age = None
        # MASQUE ещё не зарегистрирован: регистрация при deploy не удалась.
        absent = self.usque_config.with_suffix(".absent")
        self.usque_config.rename(absent)
        moment = 1000
        while moment < 1000 + 25 * 3600:
            self.tick(moment)
            moment += 30
        # Повторный deploy зарегистрировал MASQUE.
        absent.rename(self.usque_config)
        state = {}
        for _ in range(60):
            state = self.tick(moment)
            moment += 30
        # Раньше начало попытки через сутки считалось несуществующим, и срок до
        # пробы другого протокола отсчитывался заново при каждой проверке.
        self.assertEqual(state["transport"], "masque")


class ProbeRunEndsAfterAStop(unittest.TestCase):
    """R1. Проверка списка заканчивается, даже если отдельный вход отклонён уже после остановки."""

    def config(self, root: Path):
        state = root / "run"
        state.mkdir(parents=True)
        for name in ("etc", "policy", "watch"):
            (root / name).mkdir()
        (root / "secret").write_text("k\n", encoding="utf-8")
        # Прежний вход с постоянной сессией: из него программа выводит отдельный вход.
        (root / "singbox.json").write_text(json.dumps({"outbounds": [{
            "tag": "ru-socks", "server": "proxy.soax.com", "server_port": 5000,
            "username": "package-1-country-ru-sessionid-abc-sessionlength-600", "password": "p",
        }]}), encoding="utf-8")
        return refusals.Config({
            "api": "127.0.0.1:9097", "secret_path": str(root / "secret"),
            "singbox_config": str(root / "singbox.json"), "state_dir": str(state),
            "rule_set": str(state / "rule-set.json"), "list_path": str(root / "etc" / "l.json"),
            "policy_dir": str(root / "policy"), "disabled_flag": str(root / "disabled"),
            "manual_off_flag": str(root / "manual-off"), "watch_dir": str(root / "watch"),
            "sing_box_binary": "/nonexistent/sing-box",
        })

    def test_run_returns_when_the_proxy_is_switched_off_mid_run(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            cfg = self.config(Path(folder))
            release, flag_written = threading.Event(), threading.Event()
            fast_started, slow_started = threading.Event(), threading.Event()

            def answer(host: str, port: int, verdict: str, reason: str = "", why: str = "") -> dict:
                return {
                    "host": host, "port": port, "verdict": verdict, "reason": reason, "name_rep": 0, "ip_rep": 0,
                    "name_tls": "skipped", "proxy_tls": "ok" if verdict == "ok" else "skipped",
                    "direct_tls": "ok", "why": why,
                }

            def prober(_login: dict, host: str, port: int, **_kwargs: object) -> dict:
                if host == "fast.example.ru":
                    fast_started.set()
                    # Проверка не заканчивается, пока прокси не выключен: иначе программа
                    # могла начать следующую раньше, чем тест успевал поставить флаг, и
                    # итог зависел от того, какой поток проснулся первым.
                    flag_written.wait(10)
                if host == "slow.example.ru":
                    slow_started.set()
                    release.wait(10)
                    # Пока эта проверка шла, SOAX перестал принимать отдельный вход.
                    return answer(host, port, "unknown", "login", "SOAX не принял имя или пароль")
                return answer(host, port, "ok")

            hosts = ["fast.example.ru", "slow.example.ru", "third.example.ru", "fourth.example.ru"]
            run = refusals.ProbeRun(cfg, hosts, 443, prober, stream=io.StringIO())
            outcome: dict = {}
            thread = threading.Thread(target=lambda: outcome.update(results=run.run()), daemon=True)
            thread.start()
            # Обе первые проверки идут (отдельный вход - по две сразу): прокси
            # выключают посреди прохода.
            self.assertTrue(fast_started.wait(5))
            self.assertTrue(slow_started.wait(5))
            cfg.manual_off_flag.write_text("", encoding="utf-8")  # владелец выполнил ru-proxy off
            flag_written.set()
            # Программа замечает выключение перед следующей проверкой. Отказ отдельного
            # входа должен прийти уже после остановки: в этом и состоит случай.
            deadline = time.monotonic() + 5
            while not run.stopped and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(run.stopped, "остановка не замечена")
            release.set()
            thread.join(6)
            # Раньше имя возвращалось в очередь, которую после остановки никто не разбирает.
            self.assertFalse(thread.is_alive(), "проверка не закончилась")
            self.assertEqual([item["verdict"] for item in outcome["results"]], ["ok"] + ["unknown"] * 3)


class SoaxSmallFixes(soax_base.SoaxCase):
    """S5-S11, SU1. Мелкие ошибки автонастройки SOAX и её обвязки."""

    def test_unlimited_package_is_never_out_of_traffic(self) -> None:
        self.cycle(self.now)
        state = soax.read_state(self.cfg)
        api = mock.Mock()
        api.package.return_value = {"status": "active", "traffic_limit": None, "traffic_left": 0}
        state["package"] = None
        self.assertEqual(soax.check_package(self.cfg, api, state, self.now), "")
        # Пакет с ограничением и нулевым остатком - по-прежнему «трафик кончился».
        api.package.return_value = {"status": "active", "traffic_limit": 5 * 1024**3, "traffic_left": 0}
        state["package"] = None
        self.assertIn("кончился трафик", soax.check_package(self.cfg, api, state, self.now))

    def test_clock_stepped_back_does_not_freeze_the_repair(self) -> None:
        self.cycle(self.now)
        moment = self.now + 30
        state = self.cycle(moment, self.failing(moment))
        self.assertEqual(state["last_action"]["kind"], "rotate")
        # Часы перевели на час назад: прошлое действие оказалось «в будущем».
        earlier = moment - 3600
        state = self.cycle(earlier, self.failing(earlier))
        self.assertNotIn("ждём результата прошлого действия", state["note"])

    def test_failed_own_check_is_forgotten_when_the_proxy_works_again(self) -> None:
        self.cycle(self.now)
        state = soax.read_state(self.cfg)
        state["login"] = {"at": self.now, "ok": False, "kind": "gateway", "source": "check",
                          "session_id": (state.get("session") or {}).get("id"), "why": "шлюз SOAX недоступен"}
        soax.write_state(self.cfg, state)
        state = self.cycle(self.now + 30)
        self.assertIsNone(state["login"])
        self.assertEqual(soax.summary(self.cfg, state, self.now + 30)[0], "OK")

    def test_role_limits_match_what_the_programs_can_do(self) -> None:
        tasks = (ROOT / "roles/entry_soax_auto/tasks/main.yml").read_text(encoding="utf-8")
        self.assertIn("entry_soax_auto_watch_failures | int <= entry_ru_proxy_fail_threshold", tasks)
        self.assertIn("(entry_soax_auto_max_api_calls | int >= 5) or not (entry_soax_auto_balance_enabled", tasks)
        # Первая проверка при deploy ждёт замок, а не пропускается.
        self.assertIn('argv: ["{{ entry_soax_auto_script_path }}", run]', tasks)
        watchdog = (ROOT / "roles/entry_watchdog/templates/awg-ru-proxy-watch.sh.j2").read_text(encoding="utf-8")
        self.assertIn("'' if (entry_soax_auto_enabled | default(false) | bool) else", watchdog)
        report = (ROOT / "roles/cascade_check/templates/kalimera-report.sh.j2").read_text(encoding="utf-8")
        self.assertIn('status --report', report)
        self.assertIn("            check_soax_balance\n            check_soax_session\n", report)


class WarpRidesThroughLocalHiccups(warp_base.MasqueCase):
    """W4-W7. Разовый сбой команды и долгий перебой не ломают сторожа WARP."""

    FAST = 0.05

    def test_half_slow_tunnel_gets_the_other_protocol_tried(self) -> None:
        self.server.masque_delay = self.FAST
        moment = self.bring_up()
        self.server.warp_delay = 3.0
        state = self.ticks(moment + 10, 2, step=10)
        self.assertEqual(state["mode"], "direct")
        # Дальше туннель «наполовину медленный»: не сбой и не чистая проверка.
        self.server.warp_delay = self.FAST
        self.server.tls_outcome = [0.05, 1.5, 1.5]
        moment += 30
        seen = set()
        for _ in range(90):
            state = self.tick(moment)
            seen.add(state["transport"])
            moment += 10
        # Раньше трафик оставался на прямом выходе сколько угодно, без пробы MASQUE.
        self.assertIn("masque", seen)

    def test_failed_route_listing_is_not_a_lost_tunnel(self) -> None:
        self.bring_up()
        real = warp.run

        def flaky(argv, *args, **kwargs):
            if argv[:4] == ["ip", "-4", "route", "show"]:
                return warp.subprocess.CompletedProcess(argv, 1, "", "fork failed")
            return real(argv, *args, **kwargs)

        with mock.patch.object(warp, "run", side_effect=flaky):
            self.assertTrue(warp.tunnel_intact(self.cfg, "wireguard"))

    def test_trouble_older_than_a_week_is_still_followed(self) -> None:
        now = 2_000_000_000
        episode = {key: kind() for key, kind in warp.EPISODE_KEYS.items()}
        episode["start"] = now - 9 * 86400
        self.assertIsNone(warp.clean_episode(dict(episode), now))
        kept = warp.clean_episode(dict(episode), now, live=True)
        self.assertIsNotNone(kept)
        self.assertEqual(kept["start"], episode["start"])

    def test_connections_opened_directly_are_left_alone_by_default(self) -> None:
        # N4. Прямые соединения после возврата на WARP живут до своего конца.
        defaults = proxy_base.yaml.safe_load((ROOT / "roles/exit_warp/defaults/main.yml").read_text(encoding="utf-8"))
        self.assertEqual(defaults["exit_warp_direct_linger_seconds"], 0)
        self.assertEqual(self.cfg.direct_linger_seconds, 0)
        now = self.bring_up()
        self.server.warp_delay = 3.0
        self.ticks(now + 10, 2, step=10)
        self.server.warp_delay = self.FAST
        moment, state = now + 30, {}
        for _ in range(200):
            state = self.tick(moment)
            moment += 10
        self.assertEqual(state["mode"], "warp")
        self.assertIsNone(state["linger_at"])
        self.assertNotIn(warp_base.DIRECT_MARK, self.server.cuts)


class RussianZonesHaveOneResolver(unittest.TestCase):
    """Q1, Q2. Российское имя не разрешается зарубежной веткой ни в одной области прокси."""

    def zone_lines(self, proxy_dns: str) -> list[str]:
        text = proxy_base.render(
            proxy_base.DNS_POLICY,
            entry_ru_proxy_enabled=True,
            entry_ru_proxy_scope="all",
            entry_dns_default_port=5353,
            entry_dns_ru_port=5354,
            entry_ru_proxy_disabled_flag="/run/flag",
            entry_ru_proxy_manual_disabled_flag="/run/manual",
            sing_box_service_name="sing-box.service",
        )
        start = text.index("{\n    echo '# Сформировано awg-dns-policy")
        block = text[start:text.index('} >"$temporary"') + 1]
        script = f"proxy_dns={proxy_dns}\nproxy_port=5354\ndefault_port=5353\n{block}\n"
        output = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, check=True
        ).stdout
        return [line for line in output.splitlines() if line.startswith("server=")]

    def test_zone_goes_only_to_the_russian_doh_while_the_proxy_works(self) -> None:
        # Раньше за каждой строкой шла вторая, на Unbound, и dnsmasq выбирал между
        # ними сам: имя .ru получало ответ зарубежной ветки.
        self.assertEqual(
            self.zone_lines("true"),
            ["server=/ru/127.0.0.1#5354", "server=/xn--p1ai/127.0.0.1#5354"],
        )

    def test_zone_goes_to_unbound_when_the_proxy_is_off(self) -> None:
        self.assertEqual(
            self.zone_lines("false"),
            ["server=/ru/127.0.0.1#5353", "server=/xn--p1ai/127.0.0.1#5353"],
        )

    def test_unbound_keeps_russian_zones_in_scope_all(self) -> None:
        defaults = proxy_base.yaml.safe_load(proxy_base.DNS_DEFAULTS.read_text(encoding="utf-8"))
        rendered = proxy_base.environment().from_string(defaults["entry_dns_ru_dot_active"]).render(
            entry_dns_ru_dot_enabled=True, entry_ru_proxy_enabled=True, entry_ru_proxy_scope="all"
        )
        self.assertEqual(rendered, "True")

    def test_template_that_no_task_installs_is_gone(self) -> None:
        # Исправление двух строк server= однажды попало в этот шаблон и не подействовало.
        self.assertFalse((ROOT / "roles/entry_dns/templates/61-ru-split-dns.conf.j2").exists())


class RussianZonesCoverWhatIsReachedFromRussia(dns_base.SyncCase):
    """Q5, Q6, Q7, Q12. Имена, к которым обращаются из России, разрешает российский DoT."""

    def client_direct(self, body: str) -> str:
        tool = self.dir / "client-direct"
        tool.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        tool.chmod(0o755)
        return str(tool)

    def test_client_direct_service_and_front_names_get_russian_zones(self) -> None:
        tool = self.client_direct(
            '[ "$1" = names ] || exit 2\nprintf "vkuservideo.net\\nsberbank.com\\nBAD NAME\\n"\n'
        )
        self.write_list("se-domain", "music.sberbank.com")
        self.render_sync(
            entry_dns_ru_dot_service_names=["proxy.soax.com", "api.ipify.org", "203.0.113.7"],
            awg_client_direct_path=tool,
            groups={"front": ["front1"]},
            hostvars={"front1": {"front_cdn_domain": "cdn.example.net", "front_direct_domain": "front.example.net"}},
        )
        result = self.sync()
        self.assertEqual(result.returncode, 0, result.stderr)
        zones = dns_base.zones_of(self.output.read_text(encoding="utf-8"))
        for name in ("proxy.soax.com.", "api.ipify.org.", "cdn.example.net.", "front.example.net.",
                     "vkuservideo.net.", "sberbank.com."):
            with self.subTest(name=name):
                self.assertEqual(zones[name]["servers"], list(dns_base.YANDEX))
        # Адрес вместо имени и мусор зоной не становятся.
        self.assertFalse([name for name in zones if "203" in name or "BAD" in name.upper()])
        # Имя se-domain внутри домена client-direct остаётся на зарубежной ветке.
        self.assertEqual(zones["music.sberbank.com."]["servers"], list(dns_base.DEFAULT_DOT))

    def test_broken_client_direct_does_not_stop_the_zones(self) -> None:
        self.render_sync(awg_client_direct_path=self.client_direct("exit 1\n"))
        result = self.sync()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("client-direct не прочитан", result.stderr)
        self.assertIn("ru.", dns_base.zones_of(self.output.read_text(encoding="utf-8")))

    def test_path_selector_points_unbound_at_the_working_exit_right_after_the_restart(self) -> None:
        self.assertEqual(self.sync().returncode, 0)
        calls = self.calls.read_text(encoding="utf-8").splitlines()
        restart = calls.index("systemctl restart unbound.service")
        self.assertIn("systemctl start --no-block kalimera-exit-path.service", calls[restart:])


class ClientDirectLists(cd_base.Case):
    """Q5, V4, V5, V7. Список «напрямую с телефона» на ENTRY."""

    def test_default_groups_are_named_for_the_russian_zones(self) -> None:
        code, out, err = self.run_main("names")
        self.assertEqual(code, 0, err)
        names = out.split()
        self.assertEqual(names, sorted(set(names)))
        for name in ("gosuslugi.ru", "vkuservideo.net", "sberbank.com"):
            self.assertIn(name, names)
        # Группа вне выбора по умолчанию зон не получает.
        self.run_main("remove", *self.ns["GROUPS"])
        self.assertEqual(self.run_main("names")[1], "")

    def test_cascade_without_front_names_nothing(self) -> None:
        self.ns = self.make(front="")
        self.assertEqual(self.run_main("names")[:2], (0, ""))

    def test_se_domain_name_added_to_a_group_is_still_passed_as_an_exception(self) -> None:
        self.write_policy(se_domain=["music.yandex.ru"])
        self.assertEqual(self.run_main("add", "music.yandex.ru")[0], 0)
        # Профиль без группы custom должен оставить это имя на каскаде: раньше ENTRY
        # его не передавал, и оно уходило напрямую вместе с yandex.ru.
        self.assertIn("music.yandex.ru", self.document()["except"])

    def test_removing_a_group_keeps_mirrored_names_the_other_groups_need(self) -> None:
        self.assertEqual(self.run_main("apply", "heavy", "apps", "max", "--server")[0], 0)
        mirrored = self.policy_list("client-direct.server")
        self.assertIn("vk.com", mirrored)
        self.write_policy(entry_domain=mirrored)
        self.calls.write_text("", encoding="utf-8")
        code, _out, err = self.run_main("remove", "max", "--server")
        self.assertEqual(code, 0, err)
        removed = " ".join(self.call_lines("entry-domain del")).split()
        # VK и OK входят и в heavy, и в apps: снятие max их не убирает.
        for name in ("vk.com", "ok.ru", "userapi.com"):
            self.assertNotIn(name, removed)
        self.assertIn("vk.com", self.policy_list("client-direct.server"))

    def test_push_waits_for_the_unlocked_lists(self) -> None:
        self.ns["POLICY_DIR"] = self.root / "locked"
        self.assertEqual(self.run_main("push", "--quiet")[0], 0)
        self.assertEqual(self.call_lines("ssh"), [])
        code, _out, err = self.run_main("push")
        self.assertNotEqual(code, 0)
        self.assertEqual(self.call_lines("ssh"), [])


class ClientPathLimits(unittest.TestCase):
    """N1, N2, N5. Пределы, которые раньше оставались на значениях по умолчанию."""

    def test_nginx_keeps_a_connection_longer_than_the_client_plans(self) -> None:
        template = (ROOT / "roles/front/templates/nginx-front.conf.j2").read_text(encoding="utf-8")
        settings = (ROOT / "roles/front/templates/vless-client-settings.json.j2").read_text(encoding="utf-8")
        defaults = proxy_base.yaml.safe_load((ROOT / "roles/front/defaults/main.yml").read_text(encoding="utf-8"))
        # И соединение клиента (HTTP/2), и соединение с Xray.
        self.assertEqual(template.count("keepalive_requests {{ front_nginx_keepalive_requests"), 2)
        planned = re.search(r'"hMaxRequestTimes": "(\d+)-(\d+)"', settings)
        self.assertIsNotNone(planned)
        self.assertGreater(defaults["front_nginx_keepalive_requests"], int(planned.group(2)))

    def test_nginx_connection_limits_are_raised_together(self) -> None:
        tasks = (ROOT / "roles/front/tasks/main.yml").read_text(encoding="utf-8")
        defaults = proxy_base.yaml.safe_load((ROOT / "roles/front/defaults/main.yml").read_text(encoding="utf-8"))
        self.assertIn("worker_connections {{ front_nginx_worker_connections | int }};", tasks)
        self.assertIn("worker_rlimit_nofile {{ front_nginx_worker_rlimit_nofile | int }};", tasks)
        # На соединение клиента приходится ещё одно - с Xray.
        self.assertGreaterEqual(
            defaults["front_nginx_worker_rlimit_nofile"], 2 * defaults["front_nginx_worker_connections"]
        )

    def conntrack_max(self, **variables: object) -> int:
        text = proxy_base.render(
            ROOT / "roles/security/templates/sysctl.conf.j2",
            security_disable_ipv6=True, security_kernel_panic_reboot_seconds=10, **variables,
        )
        lines = [line for line in text.splitlines() if "nf_conntrack_max" in line and not line.startswith("#")]
        self.assertEqual(len(lines), 1)
        # Минус: без загруженного модуля ключа нет, и sysctl --system не падает.
        self.assertTrue(lines[0].startswith("-net.netfilter.nf_conntrack_max = "))
        return int(lines[0].rsplit("=", 1)[1])

    def test_conntrack_table_is_sized_by_memory_and_never_below_the_kernel_choice(self) -> None:
        self.assertEqual(self.conntrack_max(ansible_facts={"memtotal_mb": 460}), 65536)
        self.assertEqual(self.conntrack_max(ansible_facts={"memtotal_mb": 961}), 131072)
        self.assertEqual(self.conntrack_max(ansible_facts={"memtotal_mb": 3900}), 131072)
        self.assertEqual(self.conntrack_max(ansible_facts={"memtotal_mb": 7900}), 262144)
        self.assertEqual(self.conntrack_max(), 131072)
        self.assertEqual(self.conntrack_max(ansible_facts={"memtotal_mb": 961}, security_conntrack_max=500000), 500000)
        tasks = (ROOT / "roles/security/tasks/main.yml").read_text(encoding="utf-8")
        # Модуль загружается до применения sysctl: и при старте, и при deploy.
        self.assertLess(tasks.index("/etc/modules-load.d/kalimera-conntrack.conf"), tasks.index("src: sysctl.conf.j2"))


class SmallerFixesAcrossRoles(unittest.TestCase):
    """LEG, N12/P2, Q9, Q10, R2, R7-R9, V8, W2, W3, W8. Правки, видимые в тексте ролей и программ."""

    def text(self, path: str) -> str:
        return (ROOT / path).read_text(encoding="utf-8")

    def test_legacy_reality_without_the_front_backend_is_refused(self) -> None:
        tasks = proxy_base.yaml.safe_load(self.text("roles/sing_box/tasks/main.yml"))
        check = next(task for task in tasks if task["name"] == "Проверка: REALITY без backend FRONT не поддерживается")
        expression = check["ansible.builtin.assert"]["that"][0]
        env = proxy_base.environment()
        for fallback, backend, passes in ((True, False, False), (True, True, True), (False, False, True)):
            rendered = env.from_string("{{ " + expression + " }}").render(
                reality_fallback_enabled=fallback, front_backend_enabled=backend)
            self.assertEqual(rendered, str(passes), (fallback, backend))
        # Установщик совмещённый режим не создаёт: оба признака включаются вместе с FRONT.
        self.assertIn('"front_backend_enabled": front_enabled,', self.text("scripts/lib/interactive_deploy.py"))

    def test_path_selector_waits_one_more_check_when_the_exit_leaves_through_warp(self) -> None:
        template = self.text("roles/entry_exit_path/templates/config.json.j2")
        line = next(item for item in template.splitlines() if "'fail_threshold':" in item)
        expression = line.split(":", 1)[1].rstrip().rstrip(",")
        env = proxy_base.environment()
        cases = {(3, False): "3", (3, True): "4", (5, True): "5"}
        for (threshold, warp_on), expected in cases.items():
            rendered = env.from_string("{{ " + expression + " }}").render(
                entry_exit_path_fail_threshold=threshold, exit_warp_enabled=warp_on)
            self.assertEqual(rendered, expected, (threshold, warp_on))

    def test_dns_answers_live_an_hour_at_most_and_flushed_sets_are_refilled(self) -> None:
        self.assertIn("cache-max-ttl: {{ entry_dns_cache_max_ttl | default(3600) | int }}",
                      self.text("roles/entry_dns/templates/90-awg-dot.conf.j2"))
        admin = self.text("roles/operations/templates/domain-admin.sh.j2")
        self.assertLess(admin.index("/usr/local/sbin/awg-ru-dns-sync\nfi"), admin.index("\nrefill_flushed_sets\n"))
        self.assertIn('flushed_sets+=("$policy_set")', admin)
        # Шаблон Jinja: длина массива через решётку в фигурных скобках стала бы комментарием.
        self.assertNotIn("${#", admin)

    def test_vless_clients_get_dot_refused_like_amneziawg_clients(self) -> None:
        backend = self.text("roles/front_backend/templates/front-backend.json.j2")
        hijack = backend.index('"action": "hijack-dns"')
        reject = backend.index('"port": 853,\n        "action": "reject"')
        # После перехвата обычного DNS и раньше любого выхода.
        self.assertLess(hijack, reject)
        self.assertLess(reject, backend.index('"outbound": "direct-entry"'))

    def test_refusals_service_keeps_room_for_client_checks(self) -> None:
        self.assertEqual(refusals.LIST_CHECKS_PER_TICK, 2)
        self.assertLessEqual(refusals.MAX_ENTRIES_LIMIT * 430, refusals.MAX_LIST_BYTES)
        source = self.text("roles/sing_box/files/kalimera-proxy-refusals.py")
        self.assertIn("if waiting >= LIST_CHECKS_PER_TICK:", source)
        self.assertIn("if last_poll > now or last_house > now or last_status > now:", source)
        self.assertIn('level, phrase = "OK", "RU-прокси выключен вручную', source)

    def test_front_reads_the_pushed_list_before_taking_the_lock(self) -> None:
        source = self.text("roles/front/templates/vless-user.py.j2")
        read = source.index('received = read_client_direct_input(args.base64) if args.command == "client-direct-receive"')
        self.assertLess(read, source.index("fcntl.flock(lock, fcntl.LOCK_EX)"))

    def test_warp_role_cleans_up_after_changed_numbers_and_an_interrupted_disable(self) -> None:
        tasks = proxy_base.yaml.safe_load(self.text("roles/exit_warp/tasks/main.yml"))
        names = [task["name"] for task in tasks]
        settings = names.index("Настройки сторожа WARP")
        self.assertLess(names.index("Снятие правил WARP, поставленных по прежним номерам"), settings)
        self.assertLess(names.index("Снятие выключения, которое оставил прерванный deploy"),
                        names.index("Первая проверка сторожа WARP"))
        check = tasks[0]["ansible.builtin.assert"]["that"]
        for needle in ("exit_warp_endpoint_ports | default([]) | length >= 1", "exit_warp_start_seconds | int >= 0",
                       "exit_warp_probe_timeout_seconds | float > 0"):
            self.assertIn(needle, check)
        security = self.text("roles/security/tasks/main.yml")
        self.assertIn("/off-by-deploy", security)


class DeployToolingSmallFixes(unittest.TestCase):
    """D2-D5, D7, D8, DU1, S6. Мелкие ошибки установщика и шлюза администратора."""

    DETACH = (ROOT / "scripts/lib/deploy_detach.py").read_text(encoding="utf-8")
    DEPLOY = (ROOT / "scripts/lib/interactive_deploy.py").read_text(encoding="utf-8")

    def test_lock_probe_does_not_take_the_lock_away_from_a_real_run(self) -> None:
        probe = self.DETACH[self.DETACH.index("for directory in state_directories(environment):"):]
        probe = probe[:probe.index("return \"\"")]
        self.assertIn("fcntl.LOCK_SH | fcntl.LOCK_NB", probe)
        self.assertNotIn("LOCK_EX", probe)

    def test_quit_key_interrupts_the_deploy_and_nohup_keeps_its_output(self) -> None:
        self.assertIn("handlers.append((signal.SIGQUIT, _interrupt))", self.DETACH)
        self.assertIn("signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN", self.DETACH)

    def test_stalled_terminal_no_longer_interrupts_the_deploy(self) -> None:
        block = self.DETACH[self.DETACH.index("if reason and self._stalled_terminal is None:"):]
        block = block[:block.index("log = self.current_log()")]
        for name in ("SIGINT", "SIGQUIT", "SIGTSTP"):
            self.assertIn(f'"{name}"', block)
        self.assertIn("signal.SIG_IGN", block)
        # Курсор возвращается, и строка говорит, что терминал занят.
        self.assertIn("\\033[?25h", block)
        self.assertIn("в новом сеансе", block)

    def test_telegram_is_asked_before_the_proxy_switches(self) -> None:
        flags = [switch.flag for switch in deploy.FEATURE_SWITCHES]
        self.assertLess(flags.index("--enable-telegram"), flags.index("--enable-ru-proxy"))
        self.assertLess(flags.index("--enable-telegram"), flags.index("--enable-soax-auto"))

    def test_proxy_dialog_keeps_the_scope_and_skips_the_address_with_soax_auto(self) -> None:
        self.assertIn('entry_vars.get("entry_ru_proxy_scope", "all")', self.DEPLOY)
        self.assertNotIn('entry_vars.get("entry_ru_proxy_scope", "selected")', self.DEPLOY)
        question = self.DEPLOY.index('"Ожидаемый внешний IPv4 прокси; пусто - не проверять')
        self.assertIn("if not entry_vars.get(SOAX_AUTO_KEY):", self.DEPLOY[question - 200:question])

    def test_gateway_refuses_the_receive_form_in_any_position(self) -> None:
        gateway = (ROOT / "roles/security/templates/kalimera-admin-command.sh.j2").read_text(encoding="utf-8")
        block = gateway[gateway.index("    vless-user)"):]
        block = block[:block.index("executable=/usr/local/sbin/vless-user")]
        script = (
            "set -Eeuo pipefail\nrefused() {\n" + block.replace("    vless-user)\n", "", 1) + "\nreturn 0\n}\n"
            'refused "$@" 2>/dev/null && echo allowed\n'
        )
        for arguments, allowed in (
            (["list"], True),
            (["client-direct-receive"], False),
            (["--", "client-direct-receive"], False),
            (["export", "phone"], True),
        ):
            with self.subTest(arguments=arguments):
                result = subprocess.run(["bash", "-c", script, "gateway", *arguments],
                                        capture_output=True, text=True, check=False)
                self.assertEqual("allowed" in result.stdout, allowed, result.stderr)


class Clock(ColdCase):
    """Команды переключателя читают время сами: оно то же, что у шагов теста."""

    def setUp(self) -> None:
        super().setUp()
        for name, value in {"time": lambda: self.now, "monotonic": lambda: float(self.now)}.items():
            patcher = mock.patch.object(selector.time, name, side_effect=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def follow_transport(self) -> None:
        """Путь отвечает, только если его нынешний транспорт проходит."""
        for name in (PRIMARY, STANDBY):
            self.reach[name] = 3 if self.passes[(name, self.transport(name))] else 0

    def deploy_ticks(self, count: int) -> tuple[dict, int]:
        """Deploy длиной count проверок: (состояние, сколько секунд рабочий путь молчал)."""
        hold = Path(self.document["hold_file"])
        hold.write_text("x", encoding="utf-8")
        self.addCleanup(lambda: hold.unlink(missing_ok=True))
        silent, state = 0, {}
        for _ in range(count):
            self.now += 10
            os.utime(hold, (self.now, self.now))
            self.follow_transport()
            state = selector.tick(self.cfg, self.now)
            if int(state["paths"][state["active"]]["fail"]) > 0:
                silent += 10
        hold.unlink()
        return state, silent


class DeployDuringPlannedRetest(Clock):
    """P1. Deploy, начатый во время плановой проверки прямого транспорта."""

    def test_working_path_returns_to_the_fallback_transport(self) -> None:
        self.steps(5)
        # Прямой транспорт заблокирован до обоих серверов, внутри TLS пути отвечают.
        self.passes[(PRIMARY, "awg")] = False
        self.passes[(STANDBY, "awg")] = False
        self.until(
            lambda s: s["paths"][PRIMARY]["transport"] == "tls" and int(s["paths"][PRIMARY]["fail"]) == 0,
            limit=3000,
        )
        self.until(
            lambda s: s["active"] == PRIMARY and int(s["paths"][PRIMARY]["fail"]) == 0
            and s["paths"][STANDBY]["transport"] == "tls",
            limit=6000,
        )
        self.follow_transport()
        quiet(selector.command_retest, self.cfg, argparse.Namespace())
        self.assertEqual(self.transport(PRIMARY), "awg", "проверка прямого транспорта началась")
        state, silent = self.deploy_ticks(60)
        # Раньше путь замирал на заблокированном прямом транспорте до конца deploy:
        # все 600 секунд без ответа и без перехода на другой сервер.
        self.assertEqual(state["paths"][PRIMARY]["transport"], "tls")
        self.assertEqual(int(state["paths"][state["active"]]["fail"]), 0)
        self.assertLess(silent, 2 * int(self.cfg.transport_trial_seconds) + 60)

    def test_deploy_itself_still_does_not_move_a_path_off_its_transport(self) -> None:
        self.steps(5)
        before = (self.transport(PRIMARY), self.transport(STANDBY))
        # Интерфейсы перезапускаются: путь на прямом транспорте молчит весь deploy.
        self.passes[(PRIMARY, "awg")] = False
        state, _silent = self.deploy_ticks(40)
        self.assertEqual((state["paths"][PRIMARY]["transport"], state["paths"][STANDBY]["transport"]), before)


class DrillThatNeverMovedThePath(Clock):
    """P3. Учение, которое не успело перевести путь, не оставляет вечной «проверки транспорта»."""

    def test_reserve_goes_cold_again_after_such_a_drill(self) -> None:
        self.steps(5)
        state = selector.read_state(self.cfg)
        self.assertEqual(state["paths"][STANDBY]["transport"], "awg")
        # Срок учения истёк, а путь так и остался на прямом транспорте.
        state["paths"][STANDBY]["transport_drill_until"] = self.now - 1
        selector.write_state(self.cfg, state)
        state = self.step()
        self.assertFalse(state["paths"][STANDBY]["retest_now"])
        self.until(lambda s: s["paths"][STANDBY]["cold"], limit=3000)

    def test_drill_is_refused_while_a_deploy_runs(self) -> None:
        self.steps(5)
        hold = Path(self.document["hold_file"])
        hold.write_text("x", encoding="utf-8")
        self.addCleanup(lambda: hold.unlink(missing_ok=True))
        os.utime(hold, (self.now, self.now))
        code = quiet(selector.command_transport_drill, self.cfg, argparse.Namespace(path=STANDBY, minutes=5))
        self.assertEqual(code, 1)
        self.assertEqual(int(selector.read_state(self.cfg)["paths"][STANDBY]["transport_drill_until"] or 0), 0)


if __name__ == "__main__":
    unittest.main()
