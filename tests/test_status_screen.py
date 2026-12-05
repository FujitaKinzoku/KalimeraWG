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
import unittest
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


def render(role: str, **overrides: object) -> str:
    environment = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    environment.filters["to_json"] = lambda value: json.dumps(value, ensure_ascii=False)
    environment.filters["bool"] = boolean
    values = {**BASE, "awg_node_role": role, "inventory_hostname": f"{role}-managed", **overrides}
    return environment.from_string(TEMPLATE.read_text(encoding="utf-8")).render(**values)


class Server:
    """Отрендеренная программа с подставными ответами системы."""

    def __init__(self, role: str, **overrides: object) -> None:
        self.namespace: dict = {"__name__": "kalimera_status_under_test"}
        exec(compile(render(role, **overrides), "kalimera-status", "exec"), self.namespace)
        self.active_units = {
            "fail2ban.service", "awg-quick@awg-mobile.service", "kalimera-front-backend.service", "sing-box.service",
        }
        self.audit_code = 0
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
        ns = self.namespace
        ns["run"] = self.run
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

    def run(self, argv: list[str], timeout: int = 5):
        name = Path(argv[0]).name
        if name == "ufw":
            return subprocess.CompletedProcess(argv, 0, "Status: active\n", "")
        if name == "server-audit":
            return subprocess.CompletedProcess(argv, self.audit_code, "", "")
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
            "KalimeraWG · состояние сервера", "▌ КАСКАД", "▌ КЛИЕНТЫ", "▌ МАРШРУТЫ И DNS", "▌ ЗАЩИТА",
            "┌", "OK  ENTRY: все проверки пройдены", "└", "→ весь каскад: cascade-check · команды: kalimera-help",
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
        for absent in ("▌ КЛИЕНТЫ", "▌ МАРШРУТЫ И DNS", "▌ ЗАЩИТА"):
            self.assertNotIn(absent, text)
        self.assertIn("→ подробно: kalimera · весь каскад: cascade-check · команды: kalimera-help", text)
        self.assertLess(len(text.splitlines()), 20)

    def test_cascade_without_optional_servers_shows_only_what_exists(self) -> None:
        server = Server(
            "entry", entry_standby_exit_enabled=False, terminal_summary_front_present=False,
            terminal_summary_front_cdn_enabled=False, terminal_summary_mobile_available=False,
            terminal_summary_legacy_available=False, terminal_summary_proxy_configured=False,
            transit_tls_enabled=False, awg_telegram_monitor_enabled=False,
            groups={"entry": ["entry-managed"], "exit": ["exit-managed"]},
        )
        text = server.screen()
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
        self.assertNotIn("Обратная проверка", server.screen())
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
        self.assertNotIn("Обратная проверка", server.screen())

    def test_cascade_without_the_reverse_probe_has_no_such_row_and_no_such_command(self) -> None:
        server = Server("exit", exit_reverse_probe_enabled=False)
        server.entry_silent = True
        self.assertNotIn("Обратная проверка", server.screen())
        self.assertFalse([name for name in server.names() if name.startswith("reverse-probe")])
        # На ENTRY и FRONT строки нет и при включённой функции; флаг deploy - на ENTRY.
        for role in ("entry", "front"):
            other = Server(role)
            other.entry_silent = True
            self.assertNotIn("Обратная проверка", other.screen())
            self.assertFalse([name for name in other.names() if name.startswith("reverse-probe")])
        self.assertIn("--enable-reverse-probe | --disable-…", Server("entry").names())
        self.assertNotIn("--enable-reverse-probe | --disable-…", Server("exit").names())
        self.assertIn("reverse-probe status", Server("exit").names())

    def test_cascade_without_warp_has_no_such_row_and_no_such_commands(self) -> None:
        server = Server("exit", exit_warp_enabled=False)
        text = server.screen()
        self.assertNotIn("Выход в интернет", text)
        self.assertNotIn("WARP", text)
        self.assertRegex(text, r"Транзит +ENTRY → EXIT → Интернет")
        self.assertFalse([name for name in server.names() if name.startswith("exit-warp")])
        # На ENTRY и FRONT строки нет и при включённой функции.
        for role in ("entry", "front"):
            self.assertNotIn("Выход в интернет", Server(role).screen())
            self.assertFalse([name for name in Server(role).names() if name.startswith("exit-warp")])

    def test_front_shows_entrances_and_users(self) -> None:
        text = Server("front").screen()
        self.assertRegex(text, r"FRONT · этот сервер +✓ kalimera@203\.0\.113\.30:56777")
        self.assertRegex(text, r"Прямой вход +○ не включён")
        self.assertRegex(text, r"Вход через CDN +✓ cdn\.example\.invalid:443/TCP; состояние ready")
        self.assertRegex(text, r"VLESS-пользователи +✓ 2")
        self.assertRegex(text, r"Firewall +✓ UFW активен · TCP/56777 SSH; TCP/80 ACME; TCP/443 VLESS")
        self.assertIn("OK  FRONT: все проверки пройдены", text)
        self.assertNotIn("MTU", text)


class CatalogueTests(unittest.TestCase):
    """Справочник: все команды сервера и ничего лишнего."""

    # Команды из kalimera-shell-tools, которых нет на сервере этой роли.
    ONLY = {
        "vless-user": {"front"},
        "transport-guard": {"exit"}, "exit-warp": {"exit"}, "reverse-probe": {"exit"},
        "cascade-check": {"entry"}, "cascade-reboot": {"entry"}, "maintenance-time": {"entry"},
        "exit-path": {"entry"}, "kalimera-deploy": {"entry"}, "vpn-user": {"entry"},
        "awg-mobile": {"entry"}, "awg-old": {"entry"}, "dns-status": {"entry"}, "dot-switch": {"entry"},
        "doh-switch": {"entry"}, "reality-dest-switch": {"entry"}, "ru-domain": {"entry"},
        "se-domain": {"entry"}, "entry-domain": {"entry"}, "proxy-domain": {"entry"},
        "proxy-address": {"entry"}, "ru-proxy": {"entry"}, "ru-proxy-set": {"entry"}, "ru-direct-ports": {"entry"},
    }

    def shell_commands(self) -> set[str]:
        text = SHELL_TOOLS.read_text(encoding="utf-8")
        return set(re.findall(r"^\s+function ([a-z0-9-]+) ", text, re.MULTILINE))

    def test_every_command_of_the_shell_is_in_the_catalogue_of_its_role(self) -> None:
        commands = self.shell_commands()
        self.assertGreater(len(commands), 35)
        for role in ("entry", "exit", "front"):
            words = {name.split()[0] for name in Server(role).names()}
            for command in sorted(commands):
                expected = role in self.ONLY.get(command, {"entry", "exit", "front"})
                with self.subTest(role=role, command=command):
                    self.assertEqual(command in words, expected)

    def test_every_deploy_flag_the_gateway_allows_is_listed_on_entry(self) -> None:
        gateway = GATEWAY.read_text(encoding="utf-8")
        allowed = set(re.findall(r"'--resume (--[a-z0-9-]+)'", gateway)) | {"--summary", "--terminal-only"}
        self.assertGreater(len(allowed), 25)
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


class WiringTests(unittest.TestCase):
    def test_help_shows_the_catalogue_and_login_the_short_screen(self) -> None:
        self.assertEqual(HELP.read_text(encoding="utf-8").count("kalimera-status --commands"), 2)
        tools = SHELL_TOOLS.read_text(encoding="utf-8")
        self.assertIn("alias kalimera='kalimera-status'", tools)
        self.assertIn("kalimera-admin-command kalimera-status --login", tools)
        self.assertIn("/usr/local/sbin/kalimera-status --login", tools)
        # Шлюз администратора пропускает kalimera-status с любыми аргументами.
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
                     "terminal_summary_standby_exit_interface", "terminal_summary_front_site"):
            self.assertIn(f"    {name}: >-", tasks)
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


if __name__ == "__main__":
    unittest.main()
