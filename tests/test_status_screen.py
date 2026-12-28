"""Сводный экран kalimera и справочник команд kalimera-help: по роли сервера.

Требование владельца: экран входа и команда kalimera были набором одинаковых
таблиц, где настройки, команды и результаты проверок шли вперемешку, часть
серверов каскада и часть команд не показывались вовсе. Теперь экран состояния и
справочник команд разделены, итог самодиагностики стоит внизу одним блоком, а
показано только то, что есть на сервере: по его роли и по включённым функциям
каскада.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import time
import types
import unittest
from unittest import mock
from pathlib import Path

import jinja2

ROOT = Path(__file__).parents[1]
TEMPLATE = ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2"
SHELL_TOOLS = ROOT / "roles" / "terminal" / "templates" / "kalimera-shell-tools.sh.j2"
HELP = ROOT / "roles" / "terminal" / "templates" / "kalimera-help.sh.j2"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"
DEPLOY = ROOT / "scripts" / "lib" / "interactive_deploy.py"

BASE = {
    "terminal_summary_entry_host": "192.0.2.10",
    "terminal_summary_exit_host": "198.51.100.20",
    "terminal_summary_front_present": True,
    "terminal_summary_front_host": "203.0.113.30",
    "terminal_summary_front_user": "kalimera",
    "terminal_summary_front_ssh_port": 56777,
    "terminal_summary_front_origin_domain": "origin.example.invalid",
    "terminal_summary_front_direct_enabled": False,
    "terminal_summary_front_cdn_enabled": True,
    "terminal_summary_front_cdn_state": "ready",
    "terminal_summary_front_cdn_domain": "cdn.example.invalid",
    "terminal_summary_front_backend_port": 8444,
    "terminal_summary_entry_user": "kalimera",
    "terminal_summary_exit_user": "kalimera",
    "terminal_summary_entry_ssh_port": 56777,
    "terminal_summary_exit_ssh_port": 56777,
    "terminal_summary_client_port": 443,
    "terminal_summary_legacy_port": 39744,
    "terminal_summary_mobile_port": 8443,
    "terminal_summary_entry_transit_port": 39745,
    "terminal_summary_exit_transit_port": 443,
    "terminal_summary_legacy_available": True,
    "terminal_summary_mobile_available": True,
    "terminal_summary_proxy_configured": True,
    "terminal_summary_proxy_scope": "selected",
    "terminal_summary_entry_client_interface": "awg0",
    "terminal_summary_entry_transit_interface": "awg3",
    "terminal_summary_legacy_interface": "awg-old",
    "terminal_summary_mobile_interface": "awg-mobile",
    "terminal_summary_mobile_service": "awg-quick@awg-mobile.service",
    "terminal_summary_exit_transit_interface": "awg3",
    "terminal_summary_transit_engine": "AmneziaWG kernel",
    "terminal_summary_release": "3.12.0",
    "terminal_summary_standby_exit_host": "198.51.100.40",
    "terminal_summary_standby_exit_interface": "awg4",
    "entry_standby_exit_enabled": True,
    "transit_tls_enabled": True,
    "exit_warp_enabled": True,
    "exit_reverse_probe_enabled": True,
    "entry_soax_auto_enabled": True,
    "entry_ru_proxy_enabled": True,
    "awg_telegram_monitor_enabled": True,
    "entry_dns_dot_upstreams_resolved": [{"address": "10.77.0.1@53"}],
    "groups": {"entry": ["entry-managed"], "exit": ["exit-managed", "exit-standby-managed"], "front": ["front-managed"]},
}

PATHS = {
    "mode": "auto",
    "state": {
        "active": "primary",
        "paths": {
            "primary": {"fail": 0, "reached": 3, "rtt_ms": 168, "cold": False, "transport": "awg"},
            "standby": {"fail": 0, "reached": 3, "rtt_ms": 38, "cold": True, "transport": "awg"},
        },
    },
}


def boolean(value: object) -> bool:
    return value is True or str(value).strip().lower() in ("true", "yes", "1", "on")


def without_components(text: str) -> str:
    """Экран без раздела «КОМПОНЕНТЫ»: о нём говорят тесты ComponentTests.

    Раздел называет каждый компонент каскада, включён он или нет. Тесты о строках
    состояния («Выход в интернет», «Обратная проверка», FRONT) смотрят остальной
    экран.
    """
    lines = text.splitlines()
    start = next((index for index, line in enumerate(lines) if line.startswith("▌ КОМПОНЕНТЫ")), None)
    if start is None:
        return text
    end = next(index for index in range(start + 1, len(lines)) if lines[index].startswith("▌ "))
    return "\n".join(lines[:start] + lines[end:])


def gateway_deploy_flags() -> set[str]:
    """Флаги kalimera-deploy, которые называет шлюз администратора в своей ветви deploy."""
    gateway = GATEWAY.read_text(encoding="utf-8")
    start = gateway.index("\n    kalimera-deploy)\n")
    branch = gateway[start:gateway.index("\n    cascade-reboot)\n", start)]
    # Флаг назван целиком: «--enable-...» в пояснении флагом не считается.
    return set(re.findall(r"(?<![a-z0-9-])--[a-z][a-z0-9-]*[a-z0-9](?![a-z0-9-])", branch)) - {"--resume"}


def render(role: str, **overrides: object) -> str:
    environment = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    environment.filters["to_json"] = lambda value: json.dumps(value, ensure_ascii=False)
    environment.filters["bool"] = boolean
    values = {**BASE, "awg_node_role": role, "inventory_hostname": f"{role}-managed", **overrides}
    return environment.from_string(TEMPLATE.read_text(encoding="utf-8")).render(**values)


def render_namespace(role: str) -> dict:
    """Программа как есть, без подставных ответов: для функций, которые читают систему сами."""
    namespace: dict = {"__name__": "kalimera_status_real"}
    exec(compile(render(role), "kalimera-status", "exec"), namespace)
    return namespace


class Server:
    """Отрендеренная программа с подставными ответами системы."""

    def __init__(self, role: str, **overrides: object) -> None:
        self.namespace: dict = {"__name__": "kalimera_status_under_test"}
        exec(compile(render(role, **overrides), "kalimera-status", "exec"), self.namespace)
        self.active_units = {
            "fail2ban.service", "awg-quick@awg-mobile.service", "kalimera-front-backend.service", "sing-box.service",
        }
        self.audit_code = 0
        # Запуски server-audit по очереди: (код, вывод, строки файла серьёзности,
        # секунд) или None - не уложился во время. Пусто - каждый раз audit_code.
        self.audit_runs: list = []
        self.audit_calls: list = []
        self.audit_results: str | None = None
        self.clock = 1000.0
        self.paths: dict | None = PATHS
        self.heal = "OK\x1fсамовосстановление: за 7 дней сбоев не было\x1f\x1f\n"
        self.warp: str | None = "OK\x1fвыход в интернет: через WARP\x1fбез перерыва 3 ч\x1f\n"
        # Обратная проверка: слышен ли ENTRY и строка программы для отчёта.
        self.entry_silent = False
        self.reverse: str | None = (
            "INFO\x1fобратная проверка: ENTRY не слышен 25 мин\x1fзапросов отправлено: 7; TCP: ответ "
            "есть; UDP: ответа нет\x1fчто дошло до ENTRY, показывает exit-path status на ENTRY\n"
        )
        self.updates = "#checked\t2026-12-04 06:10 UTC\nOK\tkernel\tядро актуально\t\n"
        self.reboot = False
        # Короткий экран: ресурсы сервера и рукопожатия клиентов AmneziaWG
        # (интерфейс, ключ, время в секундах; 0 - рукопожатия не было).
        self.resources: dict | None = {"load": 0.12, "cores": 2, "memory": 41, "disk": 23}
        self.handshakes: str | None = None
        ns = self.namespace
        ns["run"] = self.run
        ns["resource_facts"] = lambda: self.resources
        ns["audit_clock"] = lambda: self.clock
        ns["audit_sleep"] = self.sleep
        ns["audit_results_path"] = lambda: self.audit_results
        ns["service_active"] = lambda unit: unit in self.active_units
        ns["boot_uptime"] = lambda: 13 * 86400.0
        ns["interface_mtu"] = lambda interface: {"awg3": 1368, "awg0": 1368, "awg-mobile": 1368}.get(interface)
        ns["transit_handshake_fresh"] = lambda interface: True
        ns["mtu_state"] = lambda: {"shared_outer_pmtu": 1500}
        ns["ssh_key_only"] = lambda: True
        ns["no_logs_baseline"] = lambda: True
        ns["vless_user_count"] = lambda: 2
        ns["current_dot"] = lambda: "10.77.0.1@53"
        ns["current_ru_dot"] = lambda: "77.88.8.8@853#common.dot.dns.yandex.net"
        ns["send_telegram_reboot_notification"] = lambda: None
        real_path = ns["Path"]
        server = self

        class FakePath(type(real_path())):
            def exists(self) -> bool:  # noqa: D401
                if str(self) == "/var/run/reboot-required":
                    return server.reboot
                return False

            def read_text(self, *args, **kwargs) -> str:
                if str(self) == "/run/kalimera-updates/state":
                    if server.updates is None:
                        raise OSError
                    return server.updates
                raise OSError

        ns["Path"] = FakePath
        ns["UPDATES_STATE"] = FakePath("/run/kalimera-updates/state")

    def sleep(self, seconds: float) -> None:
        self.clock += seconds

    def run(self, argv: list[str], timeout: float = 5, env: dict | None = None):
        name = Path(argv[0]).name
        if name == "ufw":
            return subprocess.CompletedProcess(argv, 0, "Status: active\n", "")
        if name == "server-audit":
            self.audit_calls.append({"argv": argv, "timeout": timeout, "env": env})
            if not self.audit_runs:
                return subprocess.CompletedProcess(argv, self.audit_code, "", "")
            step = self.audit_runs.pop(0)
            if step is None:
                self.clock += timeout
                return None
            code, stdout, rows, seconds = step
            self.clock += seconds
            results = (env or {}).get("KALIMERA_REPORT_RESULTS")
            if results:
                with open(results, "w", encoding="utf-8") as handle:
                    handle.write("".join(f"{row}\n" for row in rows))
            return subprocess.CompletedProcess(argv, code, stdout, "")
        # Заглушки разбирают аргументы так же строго, как сами команды: вызов с
        # неизвестным аргументом у них кончается кодом 2 и пустым выводом.
        if name == "self-heal":
            if argv[1:] != ["--report"]:
                return subprocess.CompletedProcess(argv, 2, "", "Использование: self-heal")
            return subprocess.CompletedProcess(argv, 0, self.heal, "")
        if name == "exit-path" and self.paths is not None:
            if argv[1:] != ["status", "--json"]:
                return subprocess.CompletedProcess(argv, 2, "", "Использование: exit-path")
            return subprocess.CompletedProcess(argv, 0, json.dumps(self.paths), "")
        if name == "exit-warp" and self.warp is not None:
            if argv[1:] != ["status", "--report"]:
                return subprocess.CompletedProcess(argv, 2, "", "Использование: exit-warp")
            return subprocess.CompletedProcess(argv, 0, self.warp, "")
        if name == "reverse-probe" and self.reverse is not None:
            if argv[1:] == ["status", "--json"]:
                return subprocess.CompletedProcess(argv, 0, json.dumps({"silent": self.entry_silent}), "")
            if argv[1:] != ["status", "--report"]:
                return subprocess.CompletedProcess(argv, 2, "", "Использование: reverse-probe")
            return subprocess.CompletedProcess(argv, 0, self.reverse, "")
        if name == "awg" and self.handshakes is not None:
            if argv[1:] != ["show", "all", "latest-handshakes"]:
                return subprocess.CompletedProcess(argv, 2, "", "Usage: awg")
            return subprocess.CompletedProcess(argv, 0, self.handshakes, "")
        return None

    def ui(self, width: int = 99):
        return self.namespace["KalimeraUi"](io.StringIO(), fancy=False, width=width)

    def screen(self, login: bool = False, width: int = 99) -> str:
        return "\n".join(self.namespace["dashboard"](self.ui(width), login=login))

    def commands(self, width: int = 99) -> str:
        return "\n".join(self.namespace["catalogue"](self.ui(width)))

    def names(self) -> set[str]:
        return {command for _title, rows in self.namespace["command_catalogue"]() for command, _text in rows}


class EntryScreenTests(unittest.TestCase):
    def test_screen_goes_from_cascade_to_the_summary_at_the_bottom(self) -> None:
        text = Server("entry").screen()
        order = [
            "KalimeraWG · состояние сервера", "▌ КАСКАД", "▌ КЛИЕНТЫ", "▌ МАРШРУТЫ И DNS", "▌ КОМПОНЕНТЫ",
            "▌ ЗАЩИТА", "┌", "OK  ENTRY: все проверки пройдены", "└",
            "→ меню: kalimera · весь каскад: cascade-check",
        ]
        positions = [text.index(fragment) for fragment in order]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("ENTRY · v3.12.0", text.splitlines()[0])
        # Справочник команд на экране состояния не печатается.
        self.assertNotIn("vpn-user", text.replace("vless-user на FRONT", ""))
        self.assertNotIn("cascade-reboot", text)

    def test_every_server_of_the_cascade_is_on_the_screen(self) -> None:
        text = Server("entry").screen()
        self.assertRegex(text, r"ENTRY · этот сервер +✓ kalimera@192\.0\.2\.10:56777 · работает 13 дн")
        self.assertRegex(text, r"EXIT основной +✓ 198\.51\.100\.20:443 · AmneziaWG kernel · несёт трафик · задержка 168 мс")
        self.assertRegex(text, r"EXIT резервный +○ 198\.51\.100\.40 · awg4 · холодный резерв, туннель закрыт")
        self.assertRegex(text, r"FRONT +✓ origin\.example\.invalid · приём от FRONT на ENTRY активен")
        self.assertRegex(text, r"CDN +· cdn\.example\.invalid · состояние ready")

    def test_summary_collects_audit_self_heal_updates_and_reboot(self) -> None:
        text = Server("entry").screen()
        box = text[text.index("┌"):]
        self.assertRegex(box, r"│ ✓ Полная проверка +server-audit: все проверки пройдены")
        self.assertRegex(box, r"│ ✓ Самовосстановление +за 7 дней сбоев не было")
        self.assertRegex(box, r"│ ✓ Обновления +всё актуально")
        self.assertRegex(box, r"│ ✓ Перезагрузка +перезагрузка не требуется")

    def test_trouble_is_named_in_the_summary_and_changes_its_colour(self) -> None:
        server = Server("entry")
        server.heal = "WARN\x1fсамовосстановление: за 7 дней сбоев 2, не восстановлено 2\x1fTLS endpoint CDN доступен\x1fподробности\n"
        server.updates = "UPD\txray\tдоступен Xray 26.11.9, работает 26.10.31\tна ENTRY: kalimera-deploy --resume --update-xray\n"
        server.reboot = True
        text = server.screen()
        self.assertIn("WARN  ENTRY: сервер работает, есть замечания", text)
        self.assertRegex(text, r"│ ! Самовосстановление +за 7 дней сбоев 2, не восстановлено 2: TLS endpoint CDN")
        # Обновление - сведение с командой установки: итог оно не ухудшает само по себе.
        self.assertRegex(text, r"│ ↑ Обновления +доступен Xray 26\.11\.9, работает 26\.10\.31 → на ENTRY: kalimera-deploy")
        self.assertRegex(text, r"│ · Перезагрузка +требуется после обновления; выполнится автоматически")
        calm = Server("entry")
        calm.updates = server.updates
        self.assertIn("OK  ENTRY: все проверки пройдены", calm.screen())
        broken = Server("entry")
        broken.audit_code = 1
        broken.paths = json.loads(json.dumps(PATHS))
        broken.paths["state"]["paths"]["primary"].update(fail=3, reached=0)
        broken.active_units.discard("kalimera-front-backend.service")
        text = broken.screen()
        self.assertIn("FAIL  ENTRY: работа сервера нарушена", text)
        self.assertRegex(text, r"EXIT основной +✗ .* · НЕ ОТВЕЧАЕТ")
        # Строки с ошибкой повторены в итоге: он читается и без остального экрана.
        box = text[text.index("┌"):]
        self.assertRegex(box, r"│ ✗ Полная проверка +server-audit: обнаружены ошибки \(код 1\)")
        self.assertRegex(box, r"│ ✗ EXIT основной +198\.51\.100\.20:443")
        self.assertRegex(box, r"│ ✗ FRONT +origin\.example\.invalid · приём от FRONT на ENTRY НЕ АКТИВЕН")

    def test_standby_path_carrying_traffic_and_fallback_transport_are_visible(self) -> None:
        server = Server("entry")
        server.paths = json.loads(json.dumps(PATHS))
        server.paths["state"]["active"] = "standby"
        server.paths["state"]["paths"]["primary"].update(cold=True)
        server.paths["state"]["paths"]["standby"].update(cold=False, transport="tls")
        # Длинное значение переносится: сверяется текст без переносов.
        text = " ".join(server.screen().split())
        self.assertRegex(text, r"EXIT основной ○ \S+ · AmneziaWG kernel · холодный резерв, туннель закрыт")
        self.assertRegex(text, r"EXIT резервный ✓ \S+ · awg4 · несёт трафик · задержка 38 мс · запасной транспорт внутри TLS")
        self.assertNotIn("предпочитаемый", text)

    def test_preferred_standby_exit_carrying_traffic_is_not_a_remark(self) -> None:
        # exit-path prefer standby: резервный EXIT несёт трафик в обычном состоянии,
        # основной отдыхает в холодном резерве. Замечаний на экране нет.
        server = Server("entry")
        server.paths = json.loads(json.dumps(PATHS))
        server.paths["prefer"] = "standby"
        server.paths["state"]["active"] = "standby"
        server.paths["state"]["paths"]["primary"].update(cold=True)
        server.paths["state"]["paths"]["standby"].update(cold=False)
        screen = server.screen()
        text = " ".join(screen.split())
        self.assertRegex(text, r"EXIT резервный ✓ \S+ · awg4 · несёт трафик · предпочитаемый путь · задержка 38 мс")
        self.assertRegex(text, r"EXIT основной ○ \S+ · AmneziaWG kernel · холодный резерв, туннель закрыт")
        self.assertIn("OK  ENTRY: все проверки пройдены", screen)
        # Трафик ушёл на основной EXIT: пометка остаётся у резервного, пока он отвечает.
        server.paths["state"]["active"] = "primary"
        server.paths["state"]["paths"]["primary"].update(cold=False)
        text = " ".join(server.screen().split())
        self.assertRegex(text, r"EXIT резервный ✓ \S+ · awg4 · отвечает, в резерве · предпочитаемый путь")
        self.assertRegex(text, r"EXIT основной ✓ \S+ · AmneziaWG kernel · несёт трафик · задержка 168 мс")
        # Неизвестное значение читается как основной путь.
        server.paths["prefer"] = "sideways"
        self.assertNotIn("предпочитаемый", server.screen())

    def test_catalogue_lists_the_prefer_command_next_to_use(self) -> None:
        sections = dict(Server("entry").namespace["command_catalogue"]())
        paths = dict(sections["ПУТИ ДО EXIT"])
        self.assertEqual(
            paths["exit-path prefer standby|primary"], "какой EXIT обычный: трафик идёт и возвращается на него"
        )
        names = list(paths)
        self.assertEqual(names.index("exit-path prefer standby|primary"), names.index("exit-path use standby|primary") + 1)
        self.assertNotIn("exit-path prefer standby|primary", Server("exit").names())
        self.assertNotIn(
            "exit-path prefer standby|primary", Server("entry", entry_standby_exit_enabled=False).names()
        )

    def test_login_screen_is_the_short_one(self) -> None:
        server = Server("entry")
        text = server.screen(login=True)
        self.assertIn("▌ КАСКАД", text)
        self.assertIn("OK  ENTRY: все проверки пройдены", text)
        for absent in ("▌ КЛИЕНТЫ", "▌ МАРШРУТЫ И DNS", "▌ КОМПОНЕНТЫ", "▌ ЗАЩИТА"):
            self.assertNotIn(absent, text)
        # Вход называет меню и полный экран; сама команда kalimera теперь открывает меню.
        self.assertIn("→ меню: kalimera · подробно: kalimera-status", text)
        for role in ("exit", "front"):
            self.assertIn("→ меню: kalimera · команды: kalimera-help", Server(role).screen())
        # Требование владельца: сводка при входе информативнее и при этом короче.
        # В одном разделе - серверы каскада, клиенты на связи, путь RU-трафика и
        # ресурсы; итог без замечаний - одна строка рамки.
        server.handshakes = (
            f"awg0\tkeyA=\t{int(time.time()) - 20}\nawg0\tkeyB=\t{int(time.time()) - 4000}\nawg0\tkeyC=\t0\n"
            f"awg-mobile\tkeyD=\t{int(time.time()) - 60}\nawg2\tkeyE=\t{int(time.time()) - 5}\n"
        )
        text = server.screen(login=True)
        lines = text.splitlines()
        self.assertLess(len(lines), 19)
        self.assertEqual(sum(1 for line in lines if line.startswith("▌ ")), 1)
        self.assertRegex(text, r"Клиенты +· AmneziaWG: на связи 2 из 4 \(основной 1/3 · mobile 1/1\)\n")
        self.assertRegex(text, r"RU-трафик +· VPN-клиент → ENTRY")
        self.assertRegex(text, r"Ресурсы +✓ нагрузка 0\.12 на 2 яд\. · память 41% · диск 23%")
        self.assertRegex(text, r"FRONT +✓ origin\.example\.invalid · приём активен · CDN cdn\.example\.invalid \(ready\)")
        self.assertNotRegex(text, r"\n  CDN ")
        self.assertEqual(lines[-4:-1], ["┌" + "─" * 97 + "┐", "│ OK  ENTRY: все проверки пройдены · аудит, "
                         "самовосстановление, обновления, перезагрузка".ljust(98) + "│", "└" + "─" * 97 + "┘"])
        # Полный экран: строки CDN и проверок стоят отдельно, а сведения «сейчас» -
        # своим разделом (без RU-трафика: он есть в «МАРШРУТАХ И DNS»).
        full = server.screen()
        self.assertRegex(full, r"\n  CDN +· cdn\.example\.invalid · состояние ready")
        now = full[full.index("▌ СЕЙЧАС"):full.index("▌ КЛИЕНТЫ")]
        self.assertRegex(now, r"Клиенты +· AmneziaWG: на связи 2 из 4")
        self.assertRegex(now, r"Ресурсы +✓ нагрузка 0\.12")
        self.assertNotIn("RU-трафик", now)
        # Диск на исходе - замечание, и оно попадает в итог; память и нагрузка - нет.
        server.resources = {"load": 9.5, "cores": 2, "memory": 97, "disk": 93}
        text = server.screen(login=True)
        self.assertIn("WARN  ENTRY: сервер работает, есть замечания", text)
        self.assertRegex(text, r"! Ресурсы +нагрузка 9\.50 на 2 яд\. · память 97% · диск 93% - место на диске кончается")
        self.assertIn("✓ без замечаний: аудит, самовосстановление, обновления, перезагрузка", text)
        # Замечание не живёт только на экране входа: полный экран говорит то же.
        full = server.screen()
        self.assertIn("WARN  ENTRY: сервер работает, есть замечания", full)
        self.assertRegex(full, r"Ресурсы +! нагрузка 9\.50")
        server.resources = None
        self.assertNotIn("Ресурсы", server.screen(login=True))
        # Без прав (awg show не отвечает) строки о клиентах нет, экран цел.
        server.handshakes = None
        self.assertNotIn("Клиенты", server.screen(login=True))
        # EXIT и FRONT: строка SSH ENTRY не выводится, вход клиентов - одной строкой.
        self.assertNotIn("SSH ENTRY", Server("exit").screen(login=True))
        self.assertIn("SSH ENTRY", Server("exit").screen())
        front = Server("front").screen(login=True)
        self.assertRegex(front, r"Вход клиентов +✓ через CDN cdn\.example\.invalid \(ready\)")
        self.assertNotIn("Подписка", front)
        # Ссылка подписки, открытая из интернета, видна на обоих экранах FRONT.
        import tempfile  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as temporary:
            opened = Path(temporary)
            (opened / ("k" * 43)).write_text("[]", encoding="utf-8")
            (opened / ("k" * 43 + ".state")).write_text("{}", encoding="utf-8")
            (opened / "README").write_text("", encoding="utf-8")
            exposed = Server("front")
            exposed.namespace["SUBSCRIPTION_OPEN_DIR"] = opened
            for shown in (exposed.screen(login=True), exposed.screen()):
                self.assertRegex(shown, r"Подписка +! ссылок, открытых из интернета: 1; какие: vless-user list")
                self.assertIn("WARN  FRONT: сервер работает, есть замечания", shown)
        # Настоящие сведения о ресурсах читаются без ошибок и в своих пределах.
        facts = render_namespace("exit")["resource_facts"]()
        self.assertIsNotNone(facts)
        self.assertGreaterEqual(facts["cores"], 1)
        for key in ("memory", "disk"):
            self.assertTrue(0 <= facts[key] <= 100, facts)
        self.assertNotIn("Прямой вход", front)
        self.assertIn("Прямой вход", Server("front").screen())

    def test_cascade_without_optional_servers_shows_only_what_exists(self) -> None:
        server = Server(
            "entry", entry_standby_exit_enabled=False, terminal_summary_front_present=False,
            terminal_summary_front_cdn_enabled=False, terminal_summary_mobile_available=False,
            terminal_summary_legacy_available=False, terminal_summary_proxy_configured=False,
            transit_tls_enabled=False, awg_telegram_monitor_enabled=False,
            groups={"entry": ["entry-managed"], "exit": ["exit-managed"]},
        )
        text = without_components(server.screen())
        self.assertRegex(text, r"Канал ENTRY–EXIT +✓ 198\.51\.100\.20:443 · AmneziaWG kernel; активен; handshake подтверждён")
        for absent in ("EXIT резервный", "FRONT", "CDN", "mobile/AWG3+", "old (KeeneticOS)", "VLESS"):
            self.assertNotIn(absent, text)
        self.assertRegex(text, r"Firewall +✓ UFW активен · TCP/56777 SSH; UDP/443 клиенты; UDP/39745 только от")
        names = server.names()
        for absent in ("exit-path status", "ru-proxy status|on|off", "awg-mobile status", "telegram-test",
                       "--replace-front", "--replace-exit", "kalimera-deploy --resume --update-xray"):
            self.assertNotIn(absent, names)
        # Резервный EXIT можно добавить: команда для этого остаётся.
        self.assertIn("--enable-standby-exit", names)

    def test_proxy_traffic_and_soax_auto_follow_the_ru_proxy(self) -> None:
        # Справочник называет ru-proxy traffic рядом с ru-proxy status, пока
        # прокси настроен. Автонастройка SOAX включена только вместе с RU-прокси:
        # одна entry_soax_auto_enabled её не включает.
        server = Server("entry")
        self.assertIn("ru-proxy traffic [--hosts] [--top N]", server.names())
        self.assertTrue(server.namespace["CONFIG"]["soax_auto"])
        self.assertIn("soax-auto status", server.names())
        without_proxy = Server("entry", entry_ru_proxy_enabled=False)
        self.assertFalse(without_proxy.namespace["CONFIG"]["soax_auto"])
        self.assertNotIn("soax-auto status", without_proxy.names())
        self.assertFalse(Server("entry", entry_soax_auto_enabled=False).namespace["CONFIG"]["soax_auto"])
        self.assertNotIn("ru-proxy traffic [--hosts] [--top N]", Server("entry", terminal_summary_proxy_configured=False).names())

    def test_nothing_is_wider_than_the_terminal(self) -> None:
        for role in ("entry", "exit", "front"):
            server = Server(role)
            for width in (60, 72, 99):
                for line in (server.screen(width=width) + "\n" + server.commands(width=width)).splitlines():
                    with self.subTest(role=role, width=width):
                        self.assertLessEqual(len(line), width, line)


class OtherRolesTests(unittest.TestCase):
    def test_exit_shows_its_own_place_and_no_client_sections(self) -> None:
        primary = Server("exit").screen()
        self.assertRegex(primary, r"EXIT · этот сервер +✓ основной · работает 13 дн")
        self.assertRegex(primary, r"Канал ENTRY–EXIT +✓ от 192\.0\.2\.10 · AmneziaWG kernel; активен")
        self.assertIn("▌ СХЕМА РАБОТЫ", primary)
        self.assertIn("OK  EXIT: все проверки пройдены", primary)
        for absent in ("▌ КЛИЕНТЫ", "МАРШРУТЫ И DNS", "cascade-check"):
            self.assertNotIn(absent, primary)
        standby = Server("exit", inventory_hostname="exit-standby-managed").screen()
        self.assertRegex(standby, r"EXIT · этот сервер +✓ резервный · работает")

    def test_resting_exit_is_not_an_error(self) -> None:
        server = Server("exit", inventory_hostname="exit-standby-managed")
        server.namespace["transit_handshake_fresh"] = lambda interface: False
        text = server.screen()
        self.assertRegex(" ".join(text.split()), r"Канал ENTRY–EXIT ○ .*холодный резерв: туннель закрыт между проверками")
        self.assertIn("OK  EXIT: все проверки пройдены", text)

    def test_exit_names_how_the_traffic_leaves_to_the_internet(self) -> None:
        server = Server("exit")
        text = server.screen()
        self.assertRegex(text, r"Выход в интернет +✓ через WARP · без перерыва 3 ч")
        self.assertRegex(" ".join(text.split()), r"Транзит ENTRY → EXIT → Cloudflare WARP → Интернет; пока WARP неисправен")
        self.assertIn("OK  EXIT: все проверки пройдены", text)
        # Строка есть и на коротком экране входа.
        self.assertRegex(server.screen(login=True), r"Выход в интернет +✓ через WARP")

    def test_direct_exit_after_a_warp_failure_is_a_remark_not_a_failure(self) -> None:
        server = Server("exit")
        server.warp = (
            "WARN\x1fвыход в интернет: напрямую, WARP не отвечает\x1fс 12-04 10:02 UTC: рукопожатия с "
            "Cloudflare ещё не было\x1fвернётся само; состояние на этом сервере: exit-warp status\n"
        )
        text = " ".join(server.screen().split())
        self.assertIn("Выход в интернет ! напрямую, WARP не отвечает с 12-04 10:02 UTC: рукопожатия", text)
        self.assertIn("WARN EXIT: сервер работает, есть замечания", text)
        # Выбор оператора - не замечание.
        server.warp = "INFO\x1fвыход в интернет: напрямую, WARP выключен командой exit-warp off\x1fс 12-04 10:02 UTC\x1f\n"
        text = " ".join(server.screen().split())
        self.assertIn("Выход в интернет · напрямую, WARP выключен командой exit-warp off с 12-04 10:02 UTC", text)
        self.assertIn("OK EXIT: все проверки пройдены", text)

    def test_silent_watchdog_is_named(self) -> None:
        server = Server("exit")
        server.warp = None
        self.assertIn("сторож WARP не сообщил состояние", " ".join(server.screen().split()))

    def test_reverse_probe_row_is_shown_only_while_entry_is_silent(self) -> None:
        server = Server("exit")
        # Пока ENTRY слышен, запросы не отправляются и показывать нечего.
        self.assertNotIn("Обратная проверка", without_components(server.screen()))
        server.entry_silent = True
        text = " ".join(server.screen().split())
        self.assertIn(
            "Обратная проверка · ENTRY не слышен 25 мин · запросов отправлено: 7; TCP: ответ есть; "
            "UDP: ответа нет; подробно: reverse-probe status",
            text,
        )
        # Это измерение: замечанием оно не становится.
        self.assertIn("OK EXIT: все проверки пройдены", text)
        # Программа не ответила: строки нет, экран не ломается.
        server.reverse = None
        self.assertNotIn("Обратная проверка", without_components(server.screen()))

    def test_cascade_without_the_reverse_probe_has_no_such_row_and_no_such_command(self) -> None:
        server = Server("exit", exit_reverse_probe_enabled=False)
        server.entry_silent = True
        self.assertNotIn("Обратная проверка", without_components(server.screen()))
        self.assertFalse([name for name in server.names() if name.startswith("reverse-probe")])
        # На ENTRY и FRONT строки нет и при включённой функции; флаг deploy - на ENTRY.
        for role in ("entry", "front"):
            other = Server(role)
            other.entry_silent = True
            self.assertNotIn("Обратная проверка", without_components(other.screen()))
        self.assertFalse([name for name in Server("front").names() if name.startswith("reverse-probe")])
        # Команда EXIT есть и в справочнике ENTRY: оттуда она выполняется на EXIT.
        self.assertIn("reverse-probe status", Server("entry").names())
        self.assertNotIn("reverse-probe status", Server("entry", exit_reverse_probe_enabled=False).names())
        self.assertIn("--enable-reverse-probe | --disable-…", Server("entry").names())
        self.assertNotIn("--enable-reverse-probe | --disable-…", Server("exit").names())
        self.assertIn("reverse-probe status", Server("exit").names())

    def test_cascade_without_warp_has_no_such_row_and_no_such_commands(self) -> None:
        server = Server("exit", exit_warp_enabled=False)
        text = server.screen()
        self.assertNotIn("Выход в интернет", text)
        # О выключенном WARP говорит только раздел «КОМПОНЕНТЫ».
        self.assertNotIn("WARP", without_components(text))
        self.assertRegex(text, r"Транзит +ENTRY → EXIT → Интернет")
        self.assertFalse([name for name in server.names() if name.startswith("exit-warp")])
        # На ENTRY и FRONT строки нет и при включённой функции.
        for role in ("entry", "front"):
            self.assertNotIn("Выход в интернет", Server(role).screen())
        self.assertFalse([name for name in Server("front").names() if name.startswith("exit-warp")])
        # Команды EXIT есть и в справочнике ENTRY: оттуда они выполняются на EXIT.
        self.assertIn("exit-warp status", Server("entry").names())
        self.assertFalse([name for name in Server("entry", exit_warp_enabled=False).names()
                          if name.startswith("exit-warp")])

    def test_front_shows_entrances_and_users(self) -> None:
        text = Server("front").screen()
        self.assertRegex(text, r"FRONT · этот сервер +✓ kalimera@203\.0\.113\.30:56777")
        self.assertRegex(text, r"Прямой вход +○ не включён")
        self.assertRegex(text, r"Вход через CDN +✓ cdn\.example\.invalid:443/TCP; состояние ready")
        self.assertRegex(text, r"VLESS-пользователи +✓ 2")
        self.assertRegex(text, r"Firewall +✓ UFW активен · TCP/56777 SSH; TCP/80 ACME; TCP/443 VLESS")
        self.assertIn("OK  FRONT: все проверки пройдены", text)
        self.assertNotIn("MTU", text)


# Переменная inventory, по которой экран судит о каждом компоненте. Ключ - флаг
# установщика без «--enable-».
SWITCHES = {
    "standby-exit": "entry_standby_exit_enabled",
    "third-exit": "entry_third_exit_enabled",
    "cold-standby": "entry_exit_path_cold_standby",
    "fallback-transport": "transit_tls_enabled",
    "ssh-transport": "transit_ssh_enabled",
    "loss-switch": "entry_exit_path_loss_switch_enabled",
    "fastest-path": "entry_exit_path_fastest",
    "reverse-probe": "exit_reverse_probe_enabled",
    "size-masking": "terminal_summary_size_masking",
    "dns-signature": "terminal_summary_dns_signature",
    "dns-via-exit": "entry_dns_default_via_exit",
    "exit-warp": "exit_warp_enabled",
    "warp-zero-trust": "exit_warp_zero_trust_enabled",
    "ru-proxy": "terminal_summary_proxy_configured",
    "soax-auto": "entry_soax_auto_enabled",
    "proxy-refusal-fallback": "entry_proxy_refusal_fallback_enabled",
    "telegram": "awg_telegram_monitor_enabled",
    "front": "terminal_summary_front_present",
    "front-site": "terminal_summary_front_site",
    "spare-cdn": "terminal_summary_spare_cdn",
    "bucket-channel": "terminal_summary_bucket_channel",
    "named-profile": "terminal_summary_named_profile",
    "mobile": "terminal_summary_mobile_available",
}
NAMES = {
    "standby-exit": "Резервный EXIT",
    "third-exit": "Третий EXIT",
    "cold-standby": "Холодный резерв",
    "fallback-transport": "Запасной транспорт внутри TLS",
    "ssh-transport": "Третий транспорт внутри SSH",
    "loss-switch": "Уход с пути, который теряет пакеты",
    "fastest-path": "Выбор самого быстрого пути",
    "reverse-probe": "Обратная проверка",
    "size-masking": "Маскировка размеров пакетов",
    "dns-signature": "Первый пакет в форме ответа DNS",
    "dns-via-exit": "Зарубежный DNS через резолвер EXIT",
    "exit-warp": "Выход через Cloudflare WARP",
    "warp-zero-trust": "Zero Trust для WARP",
    "ru-proxy": "Российский SOCKS5-прокси",
    "soax-auto": "Автонастройка SOAX",
    "proxy-refusal-fallback": "Обход отказов SOAX",
    "telegram": "Уведомления в Telegram",
    "front": "Резервный вход VLESS через FRONT",
    "front-site": "Сайт в корне FRONT",
    "spare-cdn": "Запасной CDN",
    "bucket-channel": "Канал через бакет",
    "named-profile": "Запасной профиль AmneziaWG с именем",
    "mobile": "Профиль mobile/AWG3+",
}
ALL_ON = {name: True for name in SWITCHES.values()}
ALL_OFF = {name: False for name in SWITCHES.values()}
ESCAPE = re.compile(r"\x1b\[[0-9;]*m")
GREY, RESET = "\x1b[90m", "\x1b[0m"


def component_lines(server: Server, width: int = 99, fancy: bool = False) -> list[str]:
    ui = server.namespace["KalimeraUi"](io.StringIO(), fancy=fancy, width=width)
    return server.namespace["component_lines"](ui)


def component_table(server: Server, width: int = 99) -> list[tuple[str, str, str, str]]:
    """Строки раздела по порядку экрана: отметка, название, слово состояния, вторая строка."""
    rows: list[list[str]] = []
    for line in component_lines(server, width)[2:]:
        if line.startswith("      "):
            rows[-1][3] = (rows[-1][3] + " " + line.strip()).strip()
            continue
        name, word = re.split(r" {2,}", line[4:].rstrip())
        rows.append([line[2], name, word, ""])
    return [(mark, name, word, detail) for mark, name, word, detail in rows]


class ComponentTests(unittest.TestCase):
    """Раздел «КОМПОНЕНТЫ»: что в каскаде включено, что нет и какой командой включить.

    Требование владельца: включённые компоненты показаны отдельным разделом,
    невключённые - серым; компонент назван по-человечески, а не флагом, и рядом
    стоит полная команда, которая его включает.
    """

    def test_section_stands_between_the_scheme_and_the_protection(self) -> None:
        for role, before in (("entry", "▌ МАРШРУТЫ И DNS"), ("exit", "▌ СХЕМА РАБОТЫ"), ("front", "▌ СХЕМА РАБОТЫ")):
            text = Server(role).screen()
            with self.subTest(role=role):
                self.assertLess(text.index(before), text.index("▌ КОМПОНЕНТЫ"))
                self.assertLess(text.index("▌ КОМПОНЕНТЫ"), text.index("▌ ЗАЩИТА"))
        entry = Server("entry").screen()
        self.assertRegex(entry, r"▌ КОМПОНЕНТЫ ─+ включено 11 из 23\n")
        self.assertRegex(entry, r"\n  ✓ Выход через Cloudflare WARP +включён\n")
        self.assertRegex(
            entry,
            r"\n  ○ Маскировка размеров пакетов +выключена\n"
            r"      kalimera-deploy --resume --enable-size-masking\n",
        )

    def test_enabled_components_come_first_and_disabled_carry_the_full_command(self) -> None:
        rows = component_table(Server("entry"))
        marks = [mark for mark, _name, _word, _detail in rows]
        self.assertEqual(marks, ["✓"] * 11 + ["○"] * 12)
        self.assertEqual(
            [name for _mark, name, _word, _detail in rows],
            [NAMES[flag] for flag in (
                "standby-exit", "cold-standby", "fallback-transport", "reverse-probe", "exit-warp",
                "ru-proxy", "soax-auto", "proxy-refusal-fallback", "telegram", "front", "mobile",
                "third-exit", "ssh-transport", "loss-switch", "fastest-path", "size-masking", "dns-signature",
                "dns-via-exit", "warp-zero-trust",
                "front-site", "spare-cdn", "bucket-channel", "named-profile",
            )],
        )
        for mark, name, word, detail in rows:
            with self.subTest(name=name):
                if mark == "✓":
                    self.assertIn(word, ("включён", "включена", "включены"))
                    self.assertEqual(detail, "")
                else:
                    self.assertIn(word, ("выключен", "выключена", "выключены"))
                    flag = next(key for key, value in NAMES.items() if value == name)
                    self.assertEqual(detail, f"kalimera-deploy --resume --enable-{flag}")
        # Слово согласовано с названием.
        words = {name: word for _mark, name, word, _detail in rows}
        self.assertEqual(words["Обратная проверка"], "включена")
        self.assertEqual(words["Уведомления в Telegram"], "включены")
        self.assertEqual(words["Маскировка размеров пакетов"], "выключена")
        # Всё включено и всё выключено: раздел остаётся одним списком.
        self.assertEqual({mark for mark, *_rest in component_table(Server("entry", **ALL_ON))}, {"✓"})
        self.assertEqual({mark for mark, *_rest in component_table(Server("entry", **ALL_OFF))}, {"○"})
        self.assertIn("включено 23 из 23", component_lines(Server("entry", **ALL_ON))[1])
        self.assertIn("включено 0 из 23", component_lines(Server("entry", **ALL_OFF))[1])

    def test_every_component_follows_its_inventory_variable(self) -> None:
        def marks(role: str, **overrides: object) -> dict[str, str]:
            return {name: mark for mark, name, _word, _detail in component_table(Server(role, **overrides))}

        self.assertEqual(set(marks("entry", **ALL_ON).values()), {"✓"})
        # Вместе с резервным EXIT и с FRONT гаснет то, что без них не работает.
        dependants = {
            "standby-exit": ("third-exit", "cold-standby", "fallback-transport", "ssh-transport", "loss-switch", "fastest-path",
                             "reverse-probe"),
            "front": ("front-site", "spare-cdn", "bucket-channel"),
            "fallback-transport": ("ssh-transport",),
            "ru-proxy": ("soax-auto", "proxy-refusal-fallback"),
            # Zero Trust - учётная запись WireGuard выхода через WARP: без него не действует.
            "exit-warp": ("warp-zero-trust",),
        }
        for flag, variable in SWITCHES.items():
            with self.subTest(flag=flag):
                # Выключена одна переменная inventory - выключен её компонент и только он.
                off = {name for name, mark in marks("entry", **{**ALL_ON, variable: False}).items() if mark == "○"}
                self.assertEqual(off, {NAMES[flag], *(NAMES[other] for other in dependants.get(flag, ()))})
        # Резервный EXIT - признак каскада: EXIT и FRONT получают его от ENTRY, в их
        # собственном inventory переменной entry_standby_exit_enabled нет.
        self.assertEqual(marks("exit", terminal_summary_standby_exit=False)["Резервный EXIT"], "○")
        self.assertEqual(
            marks("exit", entry_standby_exit_enabled=False, terminal_summary_standby_exit=True)["Резервный EXIT"], "✓"
        )
        # То же с уходом с теряющего пути: значение приходит от ENTRY.
        self.assertEqual(
            marks("entry", terminal_summary_loss_switch=True)["Уход с пути, который теряет пакеты"], "✓"
        )

    def test_disabled_components_are_grey_in_a_terminal(self) -> None:
        server = Server("entry")
        fancy = component_lines(server, fancy=True)[2:]
        plain = component_lines(server)[2:]
        self.assertEqual(len(fancy), len(plain))
        seen = {"on": 0, "off": 0, "detail": 0}
        for painted, text in zip(fancy, plain):
            with self.subTest(line=text):
                # Тот же текст, что без терминала: отличаются только цвет и знак отметки.
                self.assertEqual(ESCAPE.sub("", painted).replace("●", "✓"), text)
                self.assertNotIn("\x1b", text)
                if text.startswith("      "):
                    self.assertEqual(painted, f"      {GREY}{text.strip()}{RESET}")
                    seen["detail"] += 1
                elif text.startswith("  ○ "):
                    self.assertEqual(painted, f"  {GREY}○{RESET} {GREY}{text[4:]}{RESET}")
                    seen["off"] += 1
                else:
                    # Включённый: зелёная отметка, название и слово обычным цветом.
                    self.assertEqual(painted, f"  \x1b[32m●{RESET} {text[4:]}")
                    seen["on"] += 1
        self.assertEqual(seen, {"on": 11, "off": 12, "detail": 12})

    def test_other_servers_show_their_own_components_and_name_entry_in_the_command(self) -> None:
        exit_rows = component_table(Server("exit", **ALL_OFF, terminal_summary_standby_exit=False))
        self.assertEqual(
            [name for _mark, name, _word, _detail in exit_rows],
            [NAMES[flag] for flag in (
                "standby-exit", "third-exit", "cold-standby", "fallback-transport", "ssh-transport", "reverse-probe",
                "size-masking",
                "dns-signature", "dns-via-exit", "exit-warp", "warp-zero-trust", "telegram",
            )],
        )
        self.assertEqual(
            {name: detail for _mark, name, _word, detail in exit_rows}["Zero Trust для WARP"],
            "сначала нужен выход через WARP",
        )
        details = {name: detail for _mark, name, _word, detail in exit_rows}
        self.assertEqual(details["Резервный EXIT"], "на ENTRY: kalimera-deploy --resume --enable-standby-exit")
        self.assertEqual(details["Выход через Cloudflare WARP"], "на ENTRY: kalimera-deploy --resume --enable-exit-warp")
        self.assertEqual(details["Уведомления в Telegram"], "на ENTRY: kalimera-deploy --resume --enable-telegram")
        front_rows = component_table(Server("front", **{**ALL_OFF, "terminal_summary_front_present": True}))
        self.assertEqual(
            front_rows,
            [
                ("○", "Уведомления в Telegram", "выключены", "на ENTRY: kalimera-deploy --resume --enable-telegram"),
                ("○", "Сайт в корне FRONT", "выключен", "на ENTRY: kalimera-deploy --resume --enable-front-site"),
                ("○", "Запасной CDN", "выключен", "на ENTRY: kalimera-deploy --resume --enable-spare-cdn"),
                ("○", "Канал через бакет", "выключен", "на ENTRY: kalimera-deploy --resume --enable-bucket-channel"),
            ],
        )
        # На ENTRY команда пишется без пометки, на остальных серверах - только с ней.
        for role, prefixed in (("entry", False), ("exit", True), ("front", True)):
            for _mark, name, _word, detail in component_table(Server(role, **ALL_OFF)):
                if "kalimera-deploy" in detail:
                    with self.subTest(role=role, name=name):
                        self.assertEqual(detail.startswith("на ENTRY: kalimera-deploy --resume --enable-"), prefixed)
                        self.assertEqual(detail.startswith("kalimera-deploy --resume --enable-"), not prefixed)
        # Компоненты одного ENTRY на других серверах не показаны.
        for role in ("exit", "front"):
            names = {name for _mark, name, _word, _detail in component_table(Server(role))}
            for foreign in ("loss-switch", "ru-proxy", "soax-auto", "front", "named-profile", "mobile"):
                self.assertNotIn(NAMES[foreign], names)

    def test_component_that_lacks_its_prerequisite_shows_the_reason_instead_of_a_command(self) -> None:
        bare = {
            name: detail for _mark, name, _word, detail in component_table(Server("entry", **ALL_OFF))
        }
        for flag in ("cold-standby", "fallback-transport", "loss-switch", "reverse-probe"):
            self.assertEqual(bare[NAMES[flag]], "сначала нужен резервный EXIT", flag)
        self.assertEqual(bare["Сайт в корне FRONT"], "сначала нужен FRONT")
        # Транспорту внутри SSH нужны и резервный EXIT, и запасной транспорт внутри TLS.
        self.assertEqual(bare[NAMES["ssh-transport"]], "сначала нужен резервный EXIT")
        # Автонастройка SOAX подстраивает российский прокси: без него включать нечего.
        self.assertEqual(bare["Автонастройка SOAX"], "сначала нужен российский прокси")
        self.assertEqual(
            {name: (mark, detail) for mark, name, _word, detail in component_table(
                Server("entry", **{**ALL_ON, "terminal_summary_proxy_configured": False}))}["Автонастройка SOAX"],
            ("○", "сначала нужен российский прокси"),
        )
        self.assertEqual(
            {name: detail for _mark, name, _word, detail in component_table(
                Server("entry", **{**ALL_OFF, "terminal_summary_proxy_configured": True}))}["Автонастройка SOAX"],
            "kalimera-deploy --resume --enable-soax-auto",
        )
        self.assertEqual(bare["Резервный EXIT"], "kalimera-deploy --resume --enable-standby-exit")
        # Значение в inventory без резервного EXIT ничего не включает: установщик
        # такую команду отклоняет, экран не обещает обратного.
        orphan = {name: (mark, detail) for mark, name, _word, detail in component_table(
            Server("entry", **{**ALL_ON, "entry_standby_exit_enabled": False}))}
        for flag in ("cold-standby", "fallback-transport", "loss-switch", "reverse-probe"):
            self.assertEqual(orphan[NAMES[flag]], ("○", "сначала нужен резервный EXIT"), flag)
        # С резервным EXIT причины нет, есть команда.
        ready = {name: detail for _mark, name, _word, detail in component_table(Server(
            "entry", **{**ALL_OFF, "entry_standby_exit_enabled": True, "terminal_summary_front_present": True}))}
        for flag in ("cold-standby", "fallback-transport", "loss-switch", "reverse-probe", "front-site"):
            self.assertEqual(ready[NAMES[flag]], f"kalimera-deploy --resume --enable-{flag}", flag)
        self.assertEqual(ready[NAMES["ssh-transport"]], "сначала нужен запасной транспорт внутри TLS")
        # Холодный резерв: условия установщика (set_cold_standby).
        userspace = dict(
            (name, (mark, detail)) for mark, name, _word, detail in component_table(
                Server("entry", terminal_summary_transit_engine="AWG 3+ userspace"))
        )
        self.assertEqual(
            userspace["Холодный резерв"], ("○", "работает только с kernel-движком туннеля ENTRY–EXIT")
        )
        # Проверка адреса выключена хотя бы у одного сервера каскада: экран любого
        # сервера, ENTRY или EXIT, называет причину, а не «включён».
        for role in ("entry", "exit"):
            blind = dict(
                (name, (mark, detail)) for mark, name, _word, detail in component_table(
                    Server(role, terminal_summary_liveness=False))
            )
            self.assertEqual(
                blind["Холодный резерв"], ("○", "нужна проверка адреса сервера, а в inventory она выключена"), role
            )
        tasks = (ROOT / "roles" / "terminal" / "tasks" / "main.yml").read_text(encoding="utf-8")
        fact = tasks[tasks.index("terminal_summary_liveness:"):]
        fact = fact[:fact.index("\n    # ")] if "\n    # " in fact else fact
        for piece in ("groups['exit']", "security_liveness_enabled", "entry_exit_path_diagnosis_enabled", "sameas', false"):
            self.assertIn(piece, fact)
        template = (ROOT / "roles" / "terminal" / "templates" / "kalimera-status.py.j2").read_text(encoding="utf-8")
        self.assertIn('"liveness": {{ \'True\' if (terminal_summary_liveness', template)
        # Путь к установщику с пробелом печатается в кавычках оболочки.
        self.assertIn("cd {shlex.quote(CONFIG['deploy_directory'])} && ./deploy", template)
        source = DEPLOY.read_text(encoding="utf-8")
        for refusal in (
            "Уход с теряющего пути работает только с резервным EXIT",
            "Обратная проверка работает только с резервным EXIT",
            "Холодный резерв работает только с резервным EXIT",
            "Запасной транспорт подключается к каскаду с резервным EXIT",
            "Холодный резерв работает только с kernel-движком туннеля ENTRY-EXIT",
            "Холодному резерву нужна проверка адреса сервера",
            "Сайт размещается на FRONT, а FRONT в каскаде нет",
        ):
            self.assertIn(refusal, source)

    def test_every_switch_of_the_installer_has_a_row(self) -> None:
        source = DEPLOY.read_text(encoding="utf-8")
        enable = set(re.findall(r'add_argument\(\s*"--enable-([a-z0-9-]+)"', source))
        disable = set(re.findall(r'add_argument\(\s*"--disable-([a-z0-9-]+)"', source))
        self.assertGreater(len(disable), 10)
        self.assertLessEqual(disable, enable)
        table = Server("entry").namespace["COMPONENTS"]
        flags = [row[0] for row in table]
        # Новый флаг установщика без строки на экране - ошибка: владелец не узнал бы
        # о компоненте из команды kalimera.
        self.assertEqual(sorted(flags), sorted(enable))
        self.assertEqual({row[0]: row[1] for row in table}, NAMES)
        self.assertEqual(set(SWITCHES), set(flags))
        allowed = {flag[len("--enable-"):] for flag in gateway_deploy_flags() if flag.startswith("--enable-")}
        for flag, _name, gender, fact, needs, roles, through_gateway in table:
            with self.subTest(flag=flag):
                # Команда kalimera-deploy показана только для флага, который шлюз
                # администратора пропускает; остальным нужен ./deploy.
                self.assertEqual(through_gateway, flag in allowed)
                self.assertIn(gender, ("m", "f", "p"))
                self.assertIn(needs, ("", "standby", "front", "proxy", "warp", "fallback"))
                self.assertIn("entry", roles)
                self.assertLessEqual(set(roles), {"entry", "exit", "front"})
                self.assertIn(f'    "{fact}": ', TEMPLATE.read_text(encoding="utf-8"))
        direct = {
            name: detail for _mark, name, _word, detail in component_table(Server("entry", **ALL_OFF))
        }
        self.assertEqual(
            direct["Резервный вход VLESS через FRONT"],
            "под root: cd /root/KalimeraWG && ./deploy --resume --enable-front",
        )
        self.assertEqual(
            direct["Профиль mobile/AWG3+"], "под root: cd /root/KalimeraWG && ./deploy --resume --enable-mobile"
        )
        moved = dict(
            (name, detail) for _mark, name, _word, detail in component_table(
                Server("entry", **ALL_OFF, security_controller_repo_path="/srv/kalimera"))
        )
        self.assertEqual(
            moved["Профиль mobile/AWG3+"], "под root: cd /srv/kalimera && ./deploy --resume --enable-mobile"
        )
        # Экран называет только команды включения: о выключении он не обещает
        # ничего, и компонент без флага --disable не выглядит выключаемым.
        for role in ("entry", "exit", "front"):
            for overrides in (ALL_ON, ALL_OFF, {}):
                self.assertNotIn("--disable-", Server(role, **overrides).screen())

    def test_names_agree_with_the_catalogue_of_commands(self) -> None:
        source = DEPLOY.read_text(encoding="utf-8")
        disable = set(re.findall(r'add_argument\(\s*"--disable-([a-z0-9-]+)"', source))
        rows: dict[str, str] = {}
        for standby in (True, False):
            for _title, section in Server("entry", entry_standby_exit_enabled=standby).namespace["command_catalogue"]():
                rows.update(section)

        def words(text: str) -> list[str]:
            return re.findall(r"[0-9a-zа-яё+/-]+", text.lower())

        checked = 0
        for flag, name, _gender, _fact, _needs, _roles, through_gateway in Server("entry").namespace["COMPONENTS"]:
            if not through_gateway:
                continue
            command = next(
                (key for key in rows if key.split()[0] == f"--enable-{flag}"), None
            )
            with self.subTest(flag=flag):
                self.assertIsNotNone(command)
                # Пояснение в справочнике содержит название компонента слово в слово.
                remaining = iter(words(rows[command]))
                self.assertTrue(all(word in remaining for word in words(name)), (name, rows[command]))
                checked += 1
        self.assertEqual(checked, 21)
        # Пара «включить | выключить» записана только у флага, который есть у установщика.
        for command in rows:
            if "--disable-" in command:
                flag = command.split()[0][len("--enable-"):] if command.startswith("--enable-") \
                    else command.split()[0][len("--disable-"):]
                self.assertIn(flag, disable, command)
        self.assertEqual(
            rows["ФЛАГ ФЛАГ ..."], "флаги --enable-… и --disable-… можно указывать по нескольку в одном запуске"
        )
        self.assertIn("раздел «КОМПОНЕНТЫ» сводного экрана", rows["kalimera-status"])
        self.assertIn("меню действий", rows["kalimera"])
        for role in ("exit", "front"):
            self.assertNotIn("ФЛАГ ФЛАГ ...", Server(role).names())

    def test_login_screen_has_no_components(self) -> None:
        for role in ("entry", "exit", "front"):
            for overrides in (ALL_ON, ALL_OFF):
                text = Server(role, **overrides).screen(login=True)
                with self.subTest(role=role):
                    self.assertNotIn("КОМПОНЕНТЫ", text)
                    self.assertNotIn("--enable-", text)
                    for name in NAMES.values():
                        self.assertNotIn(name, text)
        # Состояние компонентов на короткий экран не влияет.
        self.assertEqual(
            Server("front", **ALL_ON).screen(login=True), Server("front", **ALL_OFF).screen(login=True)
        )

    def test_components_do_not_change_the_summary(self) -> None:
        # Выключенный компонент - не замечание: итог остаётся зелёным, в рамке его нет.
        server = Server("entry", terminal_summary_size_masking=False, entry_dns_default_via_exit=False)
        text = server.screen()
        self.assertIn("OK  ENTRY: все проверки пройдены", text)
        box = text[text.index("┌"):]
        self.assertNotIn("Маскировка размеров", box)
        self.assertNotIn("--enable-", box)

    def test_section_fits_the_terminal_and_keeps_every_flag_whole(self) -> None:
        for role in ("entry", "exit", "front"):
            for overrides in (ALL_ON, ALL_OFF, {}):
                server = Server(role, **overrides)
                for width in (60, 80, 100):
                    lines = server.screen(width=width).splitlines()
                    with self.subTest(role=role, width=width, off=overrides is ALL_OFF):
                        for line in lines:
                            self.assertLessEqual(len(line), width, line)
                        # Перенос идёт только по пробелам: флаг команды не разорван.
                        whole = component_table(server, width=99)
                        narrow = component_lines(server, width=width)
                        for _mark, _name, _word, detail in whole:
                            for token in detail.split():
                                self.assertTrue(any(token in line.split() for line in narrow), token)
        # В самом узком окне длинное название переносится, а слово состояния
        # остаётся в первой строке.
        narrow = component_lines(Server("entry", **ALL_OFF), width=48)
        for line in narrow:
            self.assertLessEqual(len(line), 48, line)
        index = next(i for i, line in enumerate(narrow) if line.startswith("  ○ Уход с пути, который теряет"))
        self.assertTrue(narrow[index].endswith("  выключен"))
        self.assertEqual(narrow[index + 1], "    пакеты")
        self.assertEqual(narrow[index + 2], "      сначала нужен резервный EXIT")


class CatalogueTests(unittest.TestCase):
    """Справочник: все команды сервера и ничего лишнего."""

    # Команды из kalimera-shell-tools, которых нет на сервере этой роли. Команды
    # FRONT и EXIT есть и на ENTRY: оттуда они выполняются на нужном сервере.
    ONLY = {
        "vless-user": {"entry", "front"}, "entry-address": {"exit", "front"},
        "transport-guard": {"entry", "exit"}, "exit-warp": {"entry", "exit"}, "reverse-probe": {"entry", "exit"},
        "kalimera-on": {"entry"}, "domain-route": {"entry"}, "kalimera-domains": {"entry"},
        "cascade-check": {"entry"}, "cascade-reboot": {"entry"}, "maintenance-time": {"entry"},
        "exit-path": {"entry"}, "kalimera-deploy": {"entry"}, "vpn-user": {"entry"},
        "awg-mobile": {"entry"}, "awg-old": {"entry"}, "dns-status": {"entry"}, "dot-switch": {"entry"},
        "doh-switch": {"entry"}, "reality-dest-switch": {"entry"}, "ru-domain": {"entry"},
        "se-domain": {"entry"}, "entry-domain": {"entry"}, "proxy-domain": {"entry"},
        "proxy-address": {"entry"}, "ru-proxy": {"entry"}, "ru-proxy-set": {"entry"}, "ru-direct-ports": {"entry"},
        "proxy-trackers": {"entry"}, "soax-auto": {"entry"}, "warp-bypass": {"entry"}, "client-direct": {"entry"},
    }

    def shell_commands(self) -> set[str]:
        text = SHELL_TOOLS.read_text(encoding="utf-8")
        return set(re.findall(r"^\s+function ([a-z0-9-]+) ", text, re.MULTILINE))

    def test_every_command_of_the_shell_is_in_the_catalogue_of_its_role(self) -> None:
        commands = self.shell_commands()
        self.assertGreater(len(commands), 35)
        for role in ("entry", "exit", "front"):
            words = {name.split()[0] for name in Server(role, terminal_summary_spare_cdn=True).names()}
            for command in sorted(commands):
                expected = role in self.ONLY.get(command, {"entry", "exit", "front"})
                with self.subTest(role=role, command=command):
                    self.assertEqual(command in words, expected)

    def test_every_deploy_flag_the_gateway_allows_is_listed_on_entry(self) -> None:
        # Флаги берутся из всей ветви deploy шлюза: и когда он перечисляет команды
        # по одной, и когда принимает несколько флагов за запуск.
        allowed = gateway_deploy_flags()
        self.assertGreater(len(allowed), 25)
        self.assertLessEqual({"--summary", "--terminal-only", "--update-xray", "--enable-exit-warp"}, allowed)
        # Сверяются сами записи справочника: на экране длинная команда переносится.
        text = "\n".join(
            sorted(Server("entry", entry_standby_exit_enabled=True).names()
                   | Server("entry", entry_standby_exit_enabled=False).names())
        )
        for flag in sorted(allowed):
            with self.subTest(flag=flag):
                shown = flag in text or (
                    # Пара «включить | выключить» записана одной строкой.
                    flag.startswith("--disable-") and f"--enable-{flag[len('--disable-'):]} | --disable-…" in text
                )
                self.assertTrue(shown, flag)

    def test_sections_keep_related_commands_together(self) -> None:
        server = Server("entry")
        sections = dict(server.namespace["command_catalogue"]())
        cascade = [command for command, _text in sections["КАСКАД: ПРОВЕРКА И ОБСЛУЖИВАНИЕ"]]
        for command in ("cascade-check", "cascade-reboot", "cascade-reboot --yes", "cascade-reboot status",
                        "maintenance-time ЧЧ:ММ ЗОНА", "maintenance-time show", "controller-backup key"):
            self.assertIn(command, cascade)
        paths = [command for command, _text in sections["ПУТИ ДО EXIT"]]
        self.assertEqual(paths[:2], ["exit-path status", "exit-path check"])
        for command in ("exit-path speed", "exit-path transport-drill", "exit-path retest"):
            self.assertIn(command, paths)
        self.assertNotIn("transport-guard status", paths)
        self.assertIn("transport-guard status", Server("exit").names())
        self.assertIn("controller-backup export > ФАЙЛ", Server("front").names())

    def test_catalogue_is_a_separate_screen_with_role_and_release(self) -> None:
        text = Server("front").commands()
        self.assertIn("KalimeraWG · команды сервера", text.splitlines()[0])
        self.assertIn("FRONT · v3.12.0", text.splitlines()[0])
        self.assertIn("▌ VLESS-ПОЛЬЗОВАТЕЛИ", text)
        self.assertRegex(" ".join(text.split()), r"vless-user auto ИМЯ r1\.json \[r2\.json 3\. профиль")
        self.assertRegex(text, r"Happ для iOS +выключите No Limit Mode, иначе резерв не включится")
        self.assertNotIn("cascade-check", text)
        self.assertNotIn("┌", text)


SELF_HEAL = """\
Самовосстановление: включено.
Итог: за 7 дней сбоев 2, восстановлено 1, не восстановлено 1.
Не восстановлено:
  TLS endpoint CDN доступен - причина вне сервера: ресурс CDN или его DNS-запись
Сбои за 7 дней после загрузки сервера, время UTC:
  2026-11-28 19:33  восстановлено службой: рекурсивный DNS EXIT сервера отвечает (сброс состояния); держалось меньше минуты
Последний запуск 2026-12-03 13:38 UTC: есть неустранённые ошибки.
Последние события:
  2026-11-23 14:54 UTC  выполнено: перезапуск Fail2Ban
"""
RU_PROXY = """\
sing-box: active
watchdog: inactive
Маршрутизация через RU-прокси: ВКЛЮЧЕНА
Область: только списки proxy-domain и proxy-address; российские сети идут напрямую через ENTRY
Источник настроек: зашифрованный inventory
"""
VPN_USERS = """\
ИМЯ                      ПРОФИЛЬ     АДРЕС             ИСТОЧНИК    СОСТОЯНИЕ
------------------------ ----------- ----------------- ----------- ----------------
phone                    mobile      10.77.0.12/32     local       handshake 40 с назад
router-with-a-long-name1 balanced    10.77.0.13/32     local       без handshake
"""
DNS = (
    "dnsmasq: активна · Unbound: активна\n"
    "Основной DNS-тест: OK\n"
    "\x1eS\tЗарубежные имена: серверы DoT, запросы идут с ENTRY\n"
    "  1.1.1.1@853#cloudflare-dns.com\n"
    "Источник: зашифрованный inventory\n"
    "\x1eS\tДоменные политики\n"
    "  ru-domain     12\n"
    "Режим RU DNS: DoT напрямую с ENTRY · зон: 2 · исключений se-domain: 0 · тест: FAIL\n"
)


class RenderTests(unittest.TestCase):
    """Вывод других команд в общем стиле: kalimera-status --render ЗАГОЛОВОК."""

    def render(self, title: str, text: str, width: int = 99, role: str = "entry") -> str:
        server = Server(role)
        return "\n".join(server.namespace["render_text"](server.ui(width), title, text.split("\n")))

    def test_self_heal_gets_sections_rows_and_the_summary_at_the_bottom(self) -> None:
        text = self.render("самовосстановление", SELF_HEAL)
        lines = text.splitlines()
        self.assertIn("KalimeraWG · самовосстановление", lines[0])
        self.assertRegex(text, r"Самовосстановление +✓ включено\.")
        self.assertIn("▌ НЕ ВОССТАНОВЛЕНО", text)
        self.assertIn("▌ СБОИ ЗА 7 ДНЕЙ ПОСЛЕ ЗАГРУЗКИ СЕРВЕРА, ВРЕМЯ UTC", text)
        self.assertIn("  2026-11-28 19:33  восстановлено службой: рекурсивный DNS EXIT сервера отвечает", text)
        # Дата запуска - часть значения, а не метки.
        self.assertRegex(text, r"Последний запуск +2026-12-03 13:38 UTC: есть неустранённые ошибки\.")
        self.assertIn("▌ ПОСЛЕДНИЕ СОБЫТИЯ", text)
        # Строка «Итог» становится рамкой внизу; неустранённое делает её жёлтой.
        self.assertNotRegex(text, r"\n  Итог ")
        box = text[text.index("┌"):]
        self.assertIn("WARN  самовосстановление: за 7 дней сбоев 2, восстановлено 1, не восстановлено 1.", box)
        self.assertEqual(lines[-1][0], "└")
        calm = self.render("самовосстановление", "Самовосстановление: включено.\nИтог: за 7 дней сбоев не было.\n")
        self.assertIn("OK  самовосстановление: за 7 дней сбоев не было.", calm)

    def test_rows_take_their_state_from_the_words_of_the_command(self) -> None:
        text = self.render("российский прокси", RU_PROXY)
        self.assertRegex(text, r"sing-box +✓ active")
        self.assertRegex(text, r"watchdog +! inactive")
        self.assertRegex(text, r"Маршрутизация через RU-прокси +✓ ВКЛЮЧЕНА")
        self.assertRegex(text, r"Источник настроек +зашифрованный inventory")
        self.assertNotIn("┌", text)

    def test_ruler_of_dashes_makes_a_table(self) -> None:
        text = self.render("клиенты AmneziaWG", VPN_USERS)
        self.assertRegex(text, r"Имя +Профиль +Адрес +Источник +Состояние")
        self.assertRegex(text, r"phone +mobile +10\.77\.0\.12/32 +local +handshake 40 с назад")
        self.assertRegex(text, r"router-with-a-long-name1 +balanced +10\.77\.0\.13/32 +local +без handshake")
        self.assertNotIn("----", text)
        empty = self.render("клиенты AmneziaWG", "\n".join(VPN_USERS.splitlines()[:2]) + "\n")
        self.assertIn("записей нет", empty)

    def test_command_can_name_its_sections(self) -> None:
        text = self.render("DNS каскада", DNS)
        self.assertRegex(text, r"▌ ЗАРУБЕЖНЫЕ ИМЕНА ─+ серверы DoT, запросы идут с ENTRY")
        self.assertIn("▌ ДОМЕННЫЕ ПОЛИТИКИ", text)
        self.assertRegex(text, r"dnsmasq +✓ активна · Unbound: активна")
        self.assertRegex(text, r"Основной DNS-тест +✓ OK")
        self.assertRegex(text, r"Режим RU DNS +✗ DoT напрямую с ENTRY .* тест: FAIL")
        self.assertNotIn("\x1e", text)

    def test_colour_codes_of_the_command_are_dropped_and_width_is_kept(self) -> None:
        text = self.render("DNS каскада", "\x1b[1;36m=== DNS KALIMERAWG ===\x1b[0m\nТест: \x1b[1;32mOK\x1b[0m\n" + "слово " * 80)
        self.assertNotIn("DNS KALIMERAWG ===", text)
        self.assertRegex(text, r"Тест +✓ OK")
        for width in (60, 99):
            for line in self.render("клиенты", SELF_HEAL + VPN_USERS + "слово " * 80, width=width).splitlines():
                self.assertLessEqual(len(line), width, line)

    def test_gateway_renders_only_read_only_commands_in_a_terminal(self) -> None:
        gateway = GATEWAY.read_text(encoding="utf-8")
        block = gateway[gateway.index("render_title=''"):gateway.index("    fail2ban-client)")]
        for invocation in ("'self-heal status'", "'dns-status '", "'ru-proxy status'", "'vpn-user list'",
                           "'ru-domain list'", "'ssh-key-audit status'"):
            self.assertIn(invocation, block)
        # Действия, которые что-то меняют или спрашивают ответ, идут мимо оформления.
        for action in ("export", "delete", " on", " off", " run", " add", "create"):
            self.assertNotRegex(block, rf"'[a-z0-9-]+{action}'")
        self.assertIn('[[ -n "$render_title" && -t 1 && "${TERM:-dumb}" != dumb && -x /usr/local/sbin/kalimera-status ]]', block)
        self.assertIn('exit "${PIPESTATUS[0]}"', block)
        self.assertIn('exec "$executable" "$@"', block)


class ActionResultTests(unittest.TestCase):
    """Итоги действий в терминале: отметка состояния у строки, рамка у итога.

    Требование владельца: вывод команд - не сплошной текст, а общее оформление
    со структурой, цветом и выделением важного. Команды отвечают прежними
    предложениями (их читают тесты и другие программы), а в терминале шлюз
    пропускает их через kalimera-status --decorate.
    """

    def setUp(self) -> None:
        self.ns = Server("entry").namespace
        self.ui = self.ns["KalimeraUi"](io.StringIO(), fancy=False, width=99)

    def line(self, text: str) -> list[str]:
        return self.ns["decorate_line"](self.ui, text)

    def test_real_messages_get_the_mark_of_their_meaning(self) -> None:
        # Сообщения взяты из самих команд: domain-admin, proxy-address, ru-proxy,
        # self-heal, awg-mobile, dot-switch, doh-switch, reality-dest-switch,
        # f2b-reset, proxy-trackers и программ, которые они вызывают.
        expected = {
            "OK": (
                "example.org добавлен в proxy-domain.", "example.org перенесён из ru-domain в proxy-domain.",
                "example.org удалён из proxy-domain.", "Список proxy-domain очищен.",
                "Локальная доменная политика синхронизирована.", "192.0.2.0/24 добавлен в proxy-address.",
                "TCP-порт 8443 добавлен в прямой RU-маршрут.",
                "RU-прокси включён; сквозная проверка TCP/HTTPS пройдена.",
                "RU-прокси выключен: адреса из proxy-domain и proxy-address теперь выходят напрямую через ENTRY.",
                "Самовосстановление включено.", "Самовосстановление выключено. Включить: self-heal on",
                "Все проверки пройдены, вмешательство не требуется.",
                "Сбой был разовым и прошёл сам; вмешательство не потребовалось.", "Восстановлено: dnsmasq; sing-box",
                "Мобильный интерфейс awg-mobile включён на публичном UDP/8443.",
                "Старый интерфейс awg-old выключен; клиентские файлы сохранены.",
                "Upstream-серверы DoT проверены и применены.", "DoH проверен через активный RU-прокси и применён.",
                "dest-сайт REALITY применён.", "Все блокировки Fail2Ban сняты по явному запросу.",
                "Адрес 203.0.113.7 удалён из блокировок jail sshd.", "OK   www.example.org  AB:CD",
            ),
            "OFF": (
                "example.org уже есть в proxy-domain.", "example.org не найден в proxy-domain.",
                "Список proxy-domain уже пуст.", "Удаление отменено.",
                "Идёт kalimera-deploy: самовосстановление ничего не меняет.",
                "Адрес 203.0.113.7 не был заблокирован в jail sshd.", "Пробный запуск: списки не изменены.",
                "RU-прокси уже был выключен вручную; состояние применено повторно.",
                # «Не настроен» здесь не замечание: трафик и так идёт напрямую.
                "RU-прокси не настроен: российский трафик и так выходит напрямую через ENTRY.",
            ),
            "WARN": (
                "ВНИМАНИЕ: изменение применено, но не сохранено в зашифрованном пакете.",
                "SOAX отказывает example.org: REP=2. Через прокси сайт не откроется; без proxy-domain он идёт "
                "напрямую с ENTRY.",
                "Проверить example.org через SOAX не удалось (нет ответа): домен добавляется без проверки.",
                "WARP не включён: список начнёт действовать после kalimera-deploy --resume --enable-exit-warp.",
                "ВАЖНО: SNI на клиентах (serverName в конфиге VLESS+REALITY) нужно обновить на новое значение вручную.",
                "RU-прокси сейчас выключен (ru-proxy status): домены пойдут через прокси, когда он снова включится.",
                "Прервано: proxy-domain не изменён.", "REALITY выключен в текущей конфигурации.",
                "Учётные данные прокси не были выбраны: сначала ru-proxy-set.",
            ),
            # Отказ и откат: в них есть слова «восстановлена», «выключенным»,
            # «не найдена», которые сами по себе читались бы как успех или «уже так».
            "FAIL": (
                "Изменение proxy-address отменено из-за ошибки маршрутизации.",
                "RU-прокси не включён: сквозная проверка TCP/HTTPS завершилась ошибкой. Активирован fail-open через ENTRY.",
                "Не устранено: dnsmasq - служба не запускается",
                "FAIL www.example.org  не прошёл проверку (TLS 1.3 не согласован или сертификат нестабилен)",
                "Изменение DoT отменено; предыдущая конфигурация восстановлена.",
                "Изменение DoH отменено; предыдущая конфигурация восстановлена.",
                "Зоны российских имён не применены; предыдущая конфигурация Unbound восстановлена.",
                "Интерфейс awg-mobile не запустился и оставлен выключенным. Причина: journalctl -u awg-quick@awg-mobile",
                "Проверка через SOAX недоступна: обход отказов SOAX выключен или не установлен.",
                "Цепочка меток warp-bypass не создана: нет таблицы mangle.",
                "После удаления зон имя example.ru не разрешается.", "Команда proxy-domain не найдена",
                "DoH через RU-прокси недоступен: sing-box не был настроен.",
            ),
            "": (
                "Клиенты AmneziaWG пойдут через прокси после нового DNS-запроса имени: прежний ответ устройство "
                "хранит до часа.",
                "Изменения применяются, прервать нельзя: несколько секунд.",
                "Проверка через SOAX: доменов 12, сам домен и www.",
                # Строка таблицы proxy-trackers check: «не проверено» - не успех.
                "example.org      banks   не проверено   не проверено",
            ),
        }
        marks = {"OK": "✓", "OFF": "○", "WARN": "!", "FAIL": "✗", "": " "}
        for status, messages in expected.items():
            for message in messages:
                with self.subTest(message=message):
                    self.assertEqual(self.ns["message_status"](message), status)
                    # Текст не меняется и не переносится: только отступ и отметка.
                    self.assertEqual(self.line(message), [f"  {marks[status]} {message}"])

    def test_summary_becomes_the_box_and_nested_lines_keep_their_indent(self) -> None:
        box = self.line("Итог: добавлено 1, перенесено 0, уже были 1, пропущено (SOAX отказывает) 0.")
        self.assertEqual(box[0], "┌" + "─" * 97 + "┐")
        self.assertIn("OK  итог: добавлено 1, перенесено 0", box[1])
        # Итог, в котором что-то пропущено или не найдено, зелёным не бывает.
        for trouble in ("Итог: добавлено 1, перенесено 0, уже были 0, пропущено (SOAX отказывает) 2.",
                        "Итог: удалено 0, не найдено 3.", "Итог: не устранено 1",
                        "Итог проверки: работает через SOAX 4; SOAX отказывает 2 (правилами 2, нет ответа 0)."):
            with self.subTest(summary=trouble):
                self.assertIn("WARN  итог", self.line(trouble)[1])
        self.assertIn("OK  итог: удалено 2, не найдено 0.", self.line("Итог: удалено 2, не найдено 0.")[1])
        self.assertIn("OK  полная проверка роли entry пройдена", self.line("GOOD: полная проверка роли entry пройдена")[1])
        self.assertIn("FAIL  роль entry, ошибок: 2", self.line("BAD: роль entry, ошибок: 2")[1])
        self.assertIn("OK  будет: убрано из proxy-domain 3", self.line("Будет: убрано из proxy-domain 3, не было там 0.")[1])
        self.assertEqual(self.line("  example.org: добавлен"), ["    ✓ example.org: добавлен"])
        self.assertEqual(self.line(""), [""])
        # Длинная строка не переносится: команду и отпечаток из неё копируют целиком.
        fingerprint = "OK   www.example.org  " + ":".join(["AB"] * 32) + " " + "слово " * 30
        self.assertEqual(self.line(fingerprint), ["  ✓ " + fingerprint.strip()])

    def test_lines_styled_by_the_command_pass_untouched(self) -> None:
        for raw in ("\x1b[1;32mOK\x1b[0m уже оформлено", "ход 1\rход 2", "\x1eS\tраздел"):
            self.assertEqual(self.line(raw), [raw])
        # Строка хода выполнения стирает себя сама: следующая строка оформляется
        # как обычная, знаки стирания остаются перед ней.
        self.assertEqual(self.line("\r\x1b[Kexample.org добавлен в proxy-domain."),
                         ["\r\x1b[K  ✓ example.org добавлен в proxy-domain."])
        erased = self.line("\r\x1b[KИтог: добавлено 1.")
        self.assertEqual(erased[0], "\r\x1b[K┌" + "─" * 97 + "┐")
        self.assertEqual(self.line("\r\x1b[K"), ["\r\x1b[K"])

    def test_commands_in_the_text_are_highlighted_in_a_terminal(self) -> None:
        fancy = self.ns["KalimeraUi"](io.StringIO(), fancy=True, width=99)

        def bold(text: str) -> list[str]:
            shown = "\n".join(self.ns["decorate_line"](fancy, text))
            return re.findall(r"\x1b\[1;37m(.*?)\x1b\[0m", shown)

        self.assertEqual(bold("Проверьте связь с EXIT и FRONT (cascade-check) и выполните: sudo kalimera-secretctl seal"),
                         ["cascade-check", "sudo kalimera-secretctl seal"])
        warned = "\n".join(self.ns["decorate_line"](
            fancy, "WARP не включён: список начнёт действовать после kalimera-deploy --resume --enable-exit-warp."))
        self.assertIn("\x1b[1;37mkalimera-deploy --resume --enable-exit-warp\x1b[0m", warned)
        self.assertIn("\x1b[33mWARP не включён", warned)
        # Аргумент-домен выделяется целиком, точка в конце предложения - нет.
        self.assertEqual(bold("example.ru не найден в proxy-domain: он в списке ru-domain. Удалить оттуда: "
                              "ru-domain del example.ru."), ["proxy-domain", "ru-domain", "ru-domain del example.ru"])
        self.assertEqual(bold("Вернуть их туда: entry-domain add online.sberbank.ru"),
                         ["entry-domain add online.sberbank.ru"])
        self.assertEqual(bold("Добавить всё равно: proxy-domain add example.org --force (сайт останется)"),
                         ["proxy-domain add example.org --force"])
        # Домен, который начинается с имени команды, командой не считается.
        self.assertEqual(bold("kalimera.example добавлен в proxy-domain."), ["proxy-domain"])
        self.assertEqual(bold("maintenance.example.ru уже есть в ru-domain."), ["ru-domain"])
        self.assertEqual(bold("Клиенты VLESS переходят сразу."), [])

    def run_stream(self, feed, breaking: bool = False, keep_target: bool = True) -> tuple[bytes, bool]:
        """Оформитель между двумя настоящими каналами; feed(запись, чтение экрана) пишет вывод команды.

        Возвращает то, что дошло до экрана, и дописала ли «команда» свой вывод
        до конца (не заблокировалась ли на записи).
        """
        import os  # noqa: PLC0415
        import threading  # noqa: PLC0415

        source_read, source_write = os.pipe()
        target_read, target_write = os.pipe()
        shown: list[bytes] = []
        finished = threading.Event()
        gone: list[bool] = []

        def close_screen() -> None:
            gone.append(True)
            os.close(target_read)

        def reader() -> None:
            while True:
                try:
                    chunk = os.read(target_read, 65536)
                except OSError:
                    return
                if not chunk:
                    return
                shown.append(chunk)

        def writer() -> None:
            try:
                feed(source_write, lambda: b"".join(shown), close_screen)
            finally:
                os.close(source_write)
                finished.set()

        if keep_target:
            screen = threading.Thread(target=reader, daemon=True)
            screen.start()
        command = threading.Thread(target=writer, daemon=True)
        command.start()
        stdin = types.SimpleNamespace(fileno=lambda: source_read)
        stdout = types.SimpleNamespace(fileno=lambda: target_write, isatty=lambda: False)
        broken = mock.Mock(side_effect=RuntimeError("сбой оформления"))
        with mock.patch.object(self.ns["sys"], "stdin", stdin), mock.patch.object(self.ns["sys"], "stdout", stdout), \
                mock.patch.dict(self.ns, {"decorate_line": broken} if breaking else {}), \
                mock.patch.object(self.ns["signal"], "signal"):
            code = self.ns["decorate"]()
        self.assertEqual(code, 0)
        done = finished.wait(timeout=10)
        os.close(target_write)
        os.close(source_read)
        if keep_target:
            screen.join(timeout=10)
        if not gone:
            os.close(target_read)
        return b"".join(shown), done

    def test_prompt_without_a_newline_reaches_the_screen_before_the_answer(self) -> None:
        import os  # noqa: PLC0415

        seen: dict = {}

        def command(write: int, screen, _close) -> None:
            os.write(write, "Будут удалены записи.\nПродолжить? [y/N]: ".encode("utf-8"))
            deadline = time.time() + 5
            while time.time() < deadline and "Продолжить? [y/N]: ".encode("utf-8") not in screen():
                time.sleep(0.02)
            seen["prompt"] = screen()
            # Ответ человека завершил строку приглашения: дальше - обычные строки.
            os.write(write, "Удалено записей: 2.\n".encode("utf-8"))

        data, done = self.run_stream(command)
        self.assertTrue(done)
        self.assertTrue(seen["prompt"].decode("utf-8").endswith("Продолжить? [y/N]: "), seen["prompt"])
        self.assertIn("  ✓ Удалено записей: 2.\n", data.decode("utf-8"))
        self.assertEqual(self.ns["message_status"]("Удалено записей: 2."), "OK")

    def test_progress_line_is_shown_raw_and_the_next_line_is_styled(self) -> None:
        import os  # noqa: PLC0415

        def command(write: int, screen, _close) -> None:
            os.write(write, "\r\x1b[Kпроверено 1 из 3 · осталось ~12 с".encode("utf-8"))
            deadline = time.time() + 5
            while time.time() < deadline and "проверено 1 из 3".encode("utf-8") not in screen():
                time.sleep(0.02)
            os.write(write, "\r\x1b[K".encode("utf-8"))
            time.sleep(0.3)
            os.write(write, "Итог проверки: работает через SOAX 3.\n".encode("utf-8"))

        data, done = self.run_stream(command)
        text = data.decode("utf-8")
        self.assertTrue(done)
        self.assertIn("\r\x1b[Kпроверено 1 из 3 · осталось ~12 с", text)
        self.assertIn("│ OK  итог проверки: работает через SOAX 3.", text)

    def test_command_output_is_read_to_the_end_whatever_happens(self) -> None:
        # Оформитель стоит в конвейере после команды, которая меняет сервер. При
        # сбое оформления и при закрытом экране он дочитывает её вывод: иначе
        # команда получила бы SIGPIPE или повисла на записи посреди изменения.
        import os  # noqa: PLC0415

        tail = ("строка добавлена\n" * 20000).encode("utf-8")  # больше буфера канала
        self.assertGreater(len(tail), 300000)

        def steady(write: int, _screen, _close) -> None:
            os.write(write, "example.org добавлен в proxy-domain.\nИтог: добавлено 1.\n".encode("utf-8"))

        data, done = self.run_stream(steady)
        self.assertTrue(done)
        self.assertIn("✓ example.org добавлен в proxy-domain.", data.decode("utf-8"))
        self.assertIn("OK  итог: добавлено 1.", data.decode("utf-8"))
        # Сбой оформления: строки доходят до экрана как есть, ни одна не потеряна.
        data, done = self.run_stream(steady, breaking=True)
        self.assertTrue(done)
        self.assertEqual(data.decode("utf-8"), "example.org добавлен в proxy-domain.\nИтог: добавлено 1.\n")

        def after_the_screen_is_gone(write: int, screen, close) -> None:
            os.write(write, "первая строка добавлена\n".encode("utf-8"))
            deadline = time.time() + 5
            while time.time() < deadline and not screen():
                time.sleep(0.02)
            close()  # экран закрыт посреди вывода
            view = memoryview(tail)
            while view:
                view = view[os.write(write, view[:65536]):]

        _data, done = self.run_stream(after_the_screen_is_gone)
        self.assertTrue(done, "команда не смогла дописать вывод: оформитель перестал читать")

    def gateway_function(self) -> str:
        gateway = GATEWAY.read_text(encoding="utf-8")
        start = gateway.index("readonly decorate_actions=")
        return gateway[start:gateway.index('case "$command_name" in', start)]

    def run_gateway(self, body: str, terminal: bool, enabled: bool = True) -> tuple[int, str]:
        """Функция decorated шлюза в настоящем bash: с терминалом (pty) или без него."""
        import os  # noqa: PLC0415
        import pty  # noqa: PLC0415
        import select  # noqa: PLC0415
        import tempfile  # noqa: PLC0415

        bash = "/bin/bash"
        if not os.access(bash, os.X_OK):
            self.skipTest("нет bash")
        function = self.gateway_function()
        self.assertEqual(function.count("{{"), 1)
        function = re.sub(r"\{\{.*?\}\}", "1" if enabled else "0", function)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            program = directory / "kalimera-status.py"
            program.write_text(render("entry"), encoding="utf-8")
            wrapper = directory / "kalimera-status"
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{program}" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)
            command = directory / "command.sh"
            command.write_text("#!/bin/bash\n" + body, encoding="utf-8")
            command.chmod(0o755)
            script = directory / "gateway.sh"
            script.write_text("#!/bin/bash\nset -Eeuo pipefail\n"
                              + function.replace("/usr/local/sbin/kalimera-status", str(wrapper))
                              + f'decorated "{command}" one "two words"\n', encoding="utf-8")
            environment = {key: value for key, value in os.environ.items()
                           if key not in ("NO_COLOR", "KALIMERA_REPORT_STYLE", "COLUMNS")}
            environment["TERM"] = "xterm-256color"
            if not terminal:
                result = subprocess.run([bash, str(script)], capture_output=True, text=True, timeout=60,
                                        env=environment, check=False)
                return result.returncode, result.stdout + result.stderr
            master, slave = pty.openpty()
            process = subprocess.Popen([bash, str(script)], stdin=slave, stdout=slave, stderr=slave, env=environment,
                                       close_fds=True, start_new_session=True)
            os.close(slave)
            seen = b""
            deadline = time.time() + 60
            while time.time() < deadline:
                ready, _, _ = select.select([master], [], [], 0.2)
                if ready:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    seen += chunk
                elif process.poll() is not None:
                    break
            code = process.wait(timeout=30)
            os.close(master)
            return code, seen.decode("utf-8", errors="replace").replace("\r\n", "\n")

    BODY = (
        'echo "аргументы: $1|$2"\n'
        'echo "example.org добавлен в proxy-domain."\n'
        'echo "ВНИМАНИЕ: изменение применено, но не сохранено в зашифрованном пакете." >&2\n'
        'echo "Проверьте: sudo kalimera-secretctl seal" >&2\n'
        'echo "ход: ${KALIMERA_UI_PROGRESS:-нет}"\n'
        'echo "Итог: добавлено 1, пропущено 0."\n'
    )

    def test_gateway_function_decorates_in_a_terminal_and_keeps_the_exit_code(self) -> None:
        code, text = self.run_gateway(self.BODY + "exit 3\n", terminal=True)
        shown = re.sub(r"\x1b\[[0-9;]*m", "", text)
        lines = shown.splitlines()
        self.assertEqual(code, 3)
        # Строки обоих потоков идут в исходном порядке, каждая со своей отметкой.
        self.assertEqual(lines[:5], [
            "    аргументы: one|two words",
            "  ● example.org добавлен в proxy-domain.",
            "  ● ВНИМАНИЕ: изменение применено, но не сохранено в зашифрованном пакете.",
            "    Проверьте: sudo kalimera-secretctl seal",
            "    ход: 1",
        ])
        self.assertIn("\x1b[33mВНИМАНИЕ", text)
        self.assertIn("\x1b[1;37msudo kalimera-secretctl seal\x1b[0m", text)
        self.assertTrue(any(line.startswith("│ OK  итог: добавлено 1, пропущено 0.") for line in lines))
        # Отметки ставятся по словам строки; исход называет код возврата.
        self.assertEqual(lines[-1], "  ✗ команда завершилась с ошибкой: код 3")
        code, text = self.run_gateway(self.BODY, terminal=True)
        self.assertEqual(code, 0)
        self.assertNotIn("завершилась с ошибкой", text)

    def test_gateway_function_changes_nothing_without_a_terminal_or_when_switched_off(self) -> None:
        plain_text = ("аргументы: one|two words\nexample.org добавлен в proxy-domain.\n"
                      "ход: нет\nИтог: добавлено 1, пропущено 0.\n"
                      "ВНИМАНИЕ: изменение применено, но не сохранено в зашифрованном пакете.\n"
                      "Проверьте: sudo kalimera-secretctl seal\n")
        code, text = self.run_gateway(self.BODY + "exit 3\n", terminal=False)
        self.assertEqual((code, text), (3, plain_text))
        # Выключатель terminal_decorate_actions: и в терминале команда печатает сама.
        code, text = self.run_gateway(self.BODY + "exit 3\n", terminal=True, enabled=False)
        self.assertEqual(code, 3)
        self.assertEqual(sorted(text.splitlines()), sorted(plain_text.splitlines()))

    def test_gateway_decorates_only_the_listed_actions(self) -> None:
        gateway = GATEWAY.read_text(encoding="utf-8")
        self.assertIn("readonly decorate_actions={{ '1' if (terminal_decorate_actions | default(true) | bool) "
                      "else '0' }}", gateway)
        function = self.gateway_function()
        self.assertIn('[[ $decorate_actions -eq 1 && -t 1 && -t 2 && "${TERM:-dumb}" != dumb '
                      "&& -x /usr/local/sbin/kalimera-status ]]", function)
        self.assertIn('KALIMERA_UI_PROGRESS=1 "$@" 2>&1 | /usr/local/sbin/kalimera-status --decorate', function)
        self.assertIn('code="${PIPESTATUS[0]}"', function)
        # Прерывание с клавиатуры: шлюз завершается тем же сигналом, как при прямом запуске.
        self.assertIn('kill -INT "$$"', function)
        self.assertTrue(function.rstrip().endswith('exec "$@"\n}'))
        block = gateway[gateway.index("        decorate=0"):gateway.index("    fail2ban-client)")]
        arms = dict(re.findall(r"^            ([a-z0-9|-]+)\)\n\s+(.+)$", block, flags=re.M))
        self.assertEqual(arms, {
            "ru-domain|se-domain|entry-domain|proxy-domain|warp-bypass|proxy-address":
                'case "${1:-}" in add|del|clear|sync) decorate=1 ;; esac ;;',
            "ru-direct-ports": 'case "${1:-}" in add|del|clear|apply) decorate=1 ;; esac ;;',
            "ru-proxy|awg-mobile|awg-old": 'case "${1:-}" in on|off) decorate=1 ;; esac ;;',
            "self-heal": 'case "${1:-}" in on|off|run) decorate=1 ;; esac ;;',
            "dot-switch|doh-switch|f2b-reset": "case \"${1:-}\" in ''|status) ;; *) decorate=1 ;; esac ;;",
            "reality-dest-switch": "decorate=1 ;;",
        })
        # Формы и вправду есть у программ: ru-direct-ports применяет список словом apply.
        ports = (ROOT / "roles/operations/templates/ru-direct-ports.sh.j2").read_text(encoding="utf-8")
        self.assertIn("clear|apply|add|del) ;;", ports)
        # Команды, которые показывают секреты, спрашивают пароль или сами
        # оформляют отчёт, идут в общей ветке шлюза мимо оформителя.
        generic = gateway[gateway.index("    kalimera-status|kalimera-test|"):gateway.index("        decorate=0")]
        for name in ("vpn-user", "kalimera-secretctl", "ru-proxy-set", "awg-health", "server-audit", "cascade-check",
                     "kalimera-test", "maintenance", "update-all", "kalimera-updates", "ssh-key-audit"):
            self.assertIn(name, generic.splitlines()[0])
            self.assertNotIn(name, " ".join(arms))
        defaults = (ROOT / "roles/security/defaults/main.yml").read_text(encoding="utf-8")
        self.assertIn("terminal_decorate_actions: true", defaults)
        # Проверка через SOAX показывает ход и через оформитель.
        refusals = (ROOT / "roles/sing_box/files/kalimera-proxy-refusals.py").read_text(encoding="utf-8")
        self.assertIn('terminal = terminal or (stream is None and os.environ.get("KALIMERA_UI_PROGRESS") == "1")',
                      refusals)


class WiringTests(unittest.TestCase):
    def test_help_shows_the_catalogue_and_login_the_short_screen(self) -> None:
        self.assertEqual(HELP.read_text(encoding="utf-8").count("kalimera-status --commands"), 2)
        tools = SHELL_TOOLS.read_text(encoding="utf-8")
        # kalimera в терминале открывает меню, иначе - прежний сводный экран.
        self.assertNotIn("alias kalimera=", tools)
        self.assertIn(
            "function kalimera {\n"
            "    if [[ $# -eq 0 && -t 0 && -t 1 && -x /usr/local/sbin/kalimera-menu ]]; then\n"
            "        /usr/local/sbin/kalimera-menu\n"
            "    else\n"
            "        kalimera-status \"$@\"\n"
            "    fi\n"
            "}\n",
            tools,
        )
        self.assertIn("kalimera-admin-command kalimera-status --login", tools)
        self.assertIn("/usr/local/sbin/kalimera-status --login", tools)
        # Шлюз администратора знает kalimera-status: её экраны он показывает без пароля.
        self.assertRegex(GATEWAY.read_text(encoding="utf-8"), r"\n    kalimera-status\|kalimera-test\|")

    def test_command_line(self) -> None:
        namespace = Server("entry").namespace
        import contextlib
        import sys

        def call(*arguments: str) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            previous = sys.argv
            sys.argv = ["kalimera-status", *arguments]
            try:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = namespace["main"]()
            finally:
                sys.argv = previous
            return code, out.getvalue(), err.getvalue()

        self.assertEqual(call("--help")[:2], (0, namespace["USAGE"] + "\n"))
        self.assertEqual(call("--unknown")[0], 2)
        self.assertEqual(call("--login", "--commands")[0], 2)
        code, text, _ = call()
        self.assertEqual(code, 0)
        self.assertIn("▌ ЗАЩИТА", text)
        self.assertNotIn("\x1b", text)
        self.assertIn("▌ VPN-КЛИЕНТЫ", call("--commands")[1])
        both = call("--with-commands")[1]
        self.assertLess(both.index("▌ ЗАЩИТА"), both.index("▌ VPN-КЛИЕНТЫ"))

    def test_terminal_role_passes_release_standby_and_front_site(self) -> None:
        tasks = (ROOT / "roles" / "terminal" / "tasks" / "main.yml").read_text(encoding="utf-8")
        for name in ("terminal_summary_release", "terminal_summary_standby_exit_host",
                     "terminal_summary_standby_exit_interface", "terminal_summary_front_site",
                     "terminal_summary_standby_exit", "terminal_summary_loss_switch",
                     "terminal_summary_size_masking", "terminal_summary_dns_signature"):
            self.assertIn(f"    {name}: >-", tasks)
        # Сведения о компонентах берутся у ENTRY: их показывают и EXIT, и FRONT.
        self.assertIn("hostvars[groups['entry'][0]].entry_standby_exit_enabled | default(false) | bool", tasks)
        self.assertIn("hostvars[groups['entry'][0]].entry_exit_path_loss_switch_enabled | default(false) | bool", tasks)
        # Маскировка размеров включена, когда установщик ответил бы «уже включена»:
        # на канале до EXIT и в профиле mobile/AWG3+, если профиль есть.
        self.assertIn(
            "      {{ (source.awg3_random_trailers | default(false) | bool)\n"
            "         and ((source.awg3_mobile_random_trailers | default(false) | bool)\n"
            "              or (source.entry_mobile_awg_obfuscation | default('', true)) is not mapping) }}\n",
            tasks,
        )
        installer = DEPLOY.read_text(encoding="utf-8")
        self.assertIn('active = state["transit"] and (state["mobile"] or not has_mobile)', installer)
        self.assertIn('has_mobile = isinstance(entry_vars.get("entry_mobile_awg_obfuscation"), dict)', installer)
        # Вид первого пакета I1 роль определяет тем же правилом, что установщик,
        # а сам пакет в программу, доступную всем пользователям сервера, не попадает.
        signature = "<r 2><b 0x8[15]800001"
        self.assertIn(f"reject('match', '{signature}')", tasks)
        self.assertIn(f're.match(r"{signature}", text)', DEPLOY.read_text(encoding="utf-8"))
        template = TEMPLATE.read_text(encoding="utf-8")
        self.assertNotIn("obfuscation", template)
        self.assertNotIn(".i1", template)
        # Без этих сведений шаблон остаётся рабочим: так он рендерится в tests/render-shell.yml.
        slim = {key: value for key, value in BASE.items() if key not in (
            "terminal_summary_release", "terminal_summary_standby_exit_host",
            "terminal_summary_standby_exit_interface", "groups",
        )}
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
        environment.filters["to_json"] = lambda value: json.dumps(value, ensure_ascii=False)
        environment.filters["bool"] = boolean
        compile(environment.from_string(TEMPLATE.read_text(encoding="utf-8")).render(awg_node_role="exit", **slim),
                "kalimera-status", "exec")


AUDIT = ROOT / "roles" / "operations" / "templates" / "server-audit.sh.j2"
DNSMASQ_LABEL = "строгая проверка роли сервера: служба dnsmasq"


class AuditRetryTests(unittest.TestCase):
    """Экран входа: сбой server-audit повторяется, непройденные проверки называются.

    Живой случай 2026-12-08: экран входа попал на перезапуск dnsmasq после
    изменения списков и показал «FAIL ENTRY: работа сервера нарушена ·
    server-audit: обнаружены ошибки (код 1)», а ручной server-audit через секунды
    прошёл.
    """

    def box(self, server: Server) -> str:
        """Текст итоговой рамки без рамки и переносов строк."""
        text = server.screen(login=True)
        lines = [line.strip().strip("│").strip() for line in text[text.index("┌"):].splitlines()]
        return " ".join(" ".join(lines).split())

    def results_file(self, server: Server) -> Path:
        import tempfile  # noqa: PLC0415

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "kalimera-status-audit.test"
        path.write_text("", encoding="utf-8")
        server.audit_results = str(path)
        return path

    def test_healthy_server_runs_the_audit_once(self) -> None:
        server = Server("entry")
        # Короткий экран: проверки без замечаний названы одной строкой.
        self.assertEqual(self.box(server), "┌" + "─" * 97 + "┐ OK ENTRY: все проверки пройдены · аудит, "
                         "самовосстановление, обновления, перезагрузка └" + "─" * 97 + "┘ → меню: kalimera · "
                         "подробно: kalimera-status")
        self.assertIn("✓ Полная проверка     server-audit: все проверки пройдены", server.screen())
        self.assertEqual(len(server.audit_calls), 2)
        self.assertEqual(server.audit_calls[0]["argv"], ["/usr/local/sbin/server-audit", "--quiet"])

    def test_transient_failure_that_clears_is_ok_with_a_note(self) -> None:
        server = Server("entry")
        server.audit_runs = [(1, f"FAIL {DNSMASQ_LABEL}\n", [], 3), (0, "", [], 3)]
        box = self.box(server)
        self.assertIn("OK ENTRY: все проверки пройдены", box)
        self.assertIn(f"✓ Полная проверка server-audit: все проверки пройдены (кратковременный сбой при первой "
                      f"проверке: {DNSMASQ_LABEL})", box)
        # Остальные проверки без замечаний стоят под ней одной строкой.
        self.assertIn("✓ без замечаний: самовосстановление, обновления, перезагрузка", box)
        self.assertEqual(len(server.audit_calls), 2)
        self.assertEqual(server.clock, 1000 + 3 + 2 + 3, "повтор через 2 с")

    def test_persistent_failure_is_named_with_its_severity(self) -> None:
        server = Server("entry")
        path = self.results_file(server)
        failing = (1, f"\x1b[33mFAIL {DNSMASQ_LABEL}\x1b[0m\n", [f"FAIL\t{DNSMASQ_LABEL}\tподробности"], 2)
        server.audit_runs = [failing, failing]
        box = self.box(server)
        self.assertIn("FAIL ENTRY: работа сервера нарушена", box)
        self.assertIn(f"✗ Полная проверка server-audit: {DNSMASQ_LABEL} (подробно: server-audit)", box)
        self.assertEqual([call["env"]["KALIMERA_REPORT_RESULTS"] for call in server.audit_calls], [str(path)] * 2)
        self.assertFalse(path.exists(), "файл серьёзности удаляется")
        # Только замечания (WARN) - жёлтый итог, а не «работа нарушена».
        server = Server("entry")
        self.results_file(server)
        minor = (1, "FAIL корневой раздел заполнен менее чем на 90%\n",
                 ["WARN\tкорневой раздел заполнен менее чем на 90%\tосвободите место"], 1)
        server.audit_runs = [minor, minor]
        box = self.box(server)
        self.assertIn("WARN ENTRY: сервер работает, есть замечания", box)
        self.assertIn("! Полная проверка server-audit: корневой раздел заполнен менее чем на 90% (подробно: "
                      "server-audit)", box)

    def test_many_failures_are_shortened(self) -> None:
        server = Server("entry")
        lines = "".join(f"FAIL проверка {index}\n" for index in range(1, 5))
        server.audit_runs = [(1, lines, [], 1), (1, lines, [], 1)]
        self.assertIn("server-audit: проверка 1; проверка 2; проверка 3 и ещё 1 (подробно: server-audit)",
                      self.box(server))

    def test_retry_stays_within_the_budget(self) -> None:
        # Первый запуск шёл 16 с: повтора нет, названы проверки первого запуска.
        server = Server("entry")
        server.audit_runs = [(1, f"FAIL {DNSMASQ_LABEL}\n", [], 16)]
        self.assertIn(f"server-audit: {DNSMASQ_LABEL} (подробно: server-audit)", self.box(server))
        self.assertEqual(len(server.audit_calls), 1)
        # Повтор не уложился во время: итог первого запуска с его серьёзностью.
        server = Server("entry")
        server.audit_runs = [(1, f"FAIL {DNSMASQ_LABEL}\n", [], 4), None]
        box = self.box(server)
        self.assertIn("FAIL ENTRY: работа сервера нарушена", box)
        self.assertIn(f"✗ Полная проверка server-audit: {DNSMASQ_LABEL} (повторная проверка не завершилась за "
                      "отведённое время; подробно: server-audit)", box)
        self.assertLessEqual(server.audit_calls[1]["timeout"], 20 - 4 - 2)
        self.assertLessEqual(server.clock - 1000, 20)

    def test_slow_persistent_failure_stays_fail(self) -> None:
        # Неисправный сервер проверяется медленнее (DNS ждёт тайм-аутов): сбой,
        # который не прошёл и повторно, остаётся FAIL при любой длительности запуска.
        for seconds in (3, 6, 8, 9, 9.5, 10, 11, 11.9):
            with self.subTest(seconds=seconds):
                server = Server("entry")
                self.results_file(server)
                failing = (1, f"FAIL {DNSMASQ_LABEL}\n", [f"FAIL\t{DNSMASQ_LABEL}\tподробности"], seconds)
                server.audit_runs = [failing, failing]
                box = self.box(server)
                self.assertIn("FAIL ENTRY: работа сервера нарушена", box)
                self.assertIn(f"✗ Полная проверка server-audit: {DNSMASQ_LABEL}", box)
                self.assertLessEqual(server.clock - 1000, 20 + 0.001)
                # Повтор - только если второй запуск такой же длины успевает.
                self.assertEqual(len(server.audit_calls), 2 if seconds * 2 + 2 <= 20 else 1)
        # Замечание (WARN) первого запуска не становится FAIL, если повтор не успел.
        server = Server("entry")
        self.results_file(server)
        server.audit_runs = [(1, "FAIL диск\n", ["WARN\tдиск\tосвободите место"], 5), None]
        self.assertIn("! Полная проверка server-audit: диск (повторная проверка не завершилась за отведённое "
                      "время; подробно: server-audit)", self.box(server))

    def test_audit_timeout_text_is_not_doubled(self) -> None:
        server = Server("entry")
        server.audit_runs = [None]
        box = self.box(server)
        self.assertIn("! Полная проверка server-audit недоступен или не завершился за 12 секунд", box)
        self.assertNotIn("Полная проверка полная проверка", box)

    def test_without_names_the_code_is_shown_and_boot_grace_is_unchanged(self) -> None:
        server = Server("entry")
        server.audit_code = 1
        self.assertIn("✗ Полная проверка server-audit: обнаружены ошибки (код 1)", self.box(server))
        self.assertEqual(len(server.audit_calls), 2)
        server = Server("entry")
        server.audit_code = 1
        server.namespace["boot_uptime"] = lambda: 30.0
        server.namespace["wait_for_transit_startup"] = lambda *_args: True
        self.assertIn("инициализация после загрузки; строгая проверка ещё не завершена", self.box(server))
        self.assertEqual(len(server.audit_calls), 1)

    def test_results_file_only_for_root(self) -> None:
        import tempfile  # noqa: PLC0415
        from unittest import mock  # noqa: PLC0415

        namespace: dict = {"__name__": "kalimera_status_fresh"}
        exec(compile(render("entry"), "kalimera-status", "exec"), namespace)
        with mock.patch.object(namespace["os"], "geteuid", return_value=1000):
            self.assertIsNone(namespace["audit_results_path"]())
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(namespace["os"], "geteuid", return_value=0):
            namespace["AUDIT_RESULTS_DIR"] = directory
            path = namespace["audit_results_path"]()
            self.assertTrue(path.startswith(directory + "/kalimera-status-audit."))
            self.assertTrue(Path(path).exists())

    def test_server_audit_quiet_format_is_what_the_login_screen_reads(self) -> None:
        import os  # noqa: PLC0415
        import shutil  # noqa: PLC0415
        import tempfile  # noqa: PLC0415

        bash = shutil.which("bash")
        if bash is None or os.name == "nt":
            self.skipTest("нужен bash")
        text = AUDIT.read_text(encoding="utf-8")
        segment = text[text.index("{% raw %}"):text.index("# Строгая проверка роли")]
        segment = segment.replace("{% raw %}", "").replace("{% endraw %}", "")
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory) / "results"
            results.write_text("", encoding="utf-8")
            script = Path(directory) / "audit.sh"
            script.write_text(
                "set -Eeuo pipefail\nquiet=true\nfailures=0\ncritical=0\nwarnings=0\n" + segment
                + "audit_hint() { echo 'что сделать'; }\n"
                + f"record '{DNSMASQ_LABEL}' false\nrecord_minor 'диск' false\nrecord 'ufw' true\n"
                + "record_warn_result 'a' 'замечание' false\n",
                encoding="utf-8")
            result = subprocess.run([bash, str(script)], capture_output=True, text=True, timeout=30,
                                    env={**os.environ, "KALIMERA_REPORT_RESULTS": str(results),
                                         "KALIMERA_REPORT_STYLE": "plain"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, f"FAIL {DNSMASQ_LABEL}\nFAIL диск\n")
            self.assertEqual(results.read_text(encoding="utf-8").splitlines(),
                             [f"FAIL\t{DNSMASQ_LABEL}\tчто сделать", "WARN\tдиск\tчто сделать",
                              "WARN\tзамечание\tчто сделать"])
        # Тот же разбор, что у экрана входа.
        server = Server("entry")
        path = self.results_file(server)
        path.write_text("", encoding="utf-8")
        rows = [f"FAIL\t{DNSMASQ_LABEL}\tчто сделать", "WARN\tдиск\tчто сделать"]
        server.audit_runs = [(2, result.stdout, rows, 1), (2, result.stdout, rows, 1)]
        self.assertIn(f"server-audit: {DNSMASQ_LABEL}; диск (подробно: server-audit)", self.box(server))


if __name__ == "__main__":
    unittest.main()
