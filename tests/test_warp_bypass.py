"""Сайты мимо WARP (warp-bypass): метка на ENTRY и её смысл на EXIT.

Список warp-bypass ведёт ENTRY (domain-admin, tests/test_vless_entry_domain.py).
Сюда входит то, что делает его действующим: ENTRY ставит пакетам к адресам из
набора warp_bypass метку DSCP перед туннелем до EXIT (awg-entry-routing), EXIT
выпускает такие соединения со своего адреса (kalimera-exit-warp, тесты в
test_exit_warp.py и на настоящем ядре в test_warp_netns.py). Значения метки на
двух серверах должны совпадать.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
import unittest
from pathlib import Path

import yaml

from test_selective_proxy import ROUTING, ShellCase, render

ROOT = Path(__file__).parents[1]
ENTRY_DEFAULTS = ROOT / "roles" / "entry_routing" / "defaults" / "main.yml"
EXIT_DEFAULTS = ROOT / "roles" / "exit_warp" / "defaults" / "main.yml"
EXIT_TEMPLATE = ROOT / "roles" / "exit_warp" / "templates" / "config.json.j2"
HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
DOMAIN_ADMIN = ROOT / "roles" / "operations" / "templates" / "domain-admin.sh.j2"
DOCS = ROOT / "docs" / "exit-warp.md"
CHAIN = "KALIMERA-WARP-MARK"

# iptables-restore пишет каждый вызов в свой файл: правила маршрутизации ENTRY
# (AWG_RU_PROXY) и цепочку меток warp-bypass. Файл warp-restore-fails ломает
# только второй вызов.
RESTORE = """#!/usr/bin/env bash
state={state}
printf '%s %s\\n' "$(basename "$0")" "$*" >>"$state/calls.log"
input="$(cat)"
if [[ "$input" == *{chain}* ]]; then
    printf '%s\\n' "$input" >"$state/warp-restore.txt"
    [[ ! -e "$state/warp-restore-fails" ]] || exit 1
else
    printf '%s\\n' "$input" >"$state/restore.txt"
fi
"""


class EntryMarkTests(ShellCase):
    tools = ("ip", "iptables", "ipset")

    def setUp(self) -> None:
        super().setUp()
        tool = self.fakebin / "iptables-restore"
        tool.write_text(RESTORE.format(state=shlex.quote(str(self.dir)), chain=CHAIN), encoding="utf-8")
        tool.chmod(0o755)

    def routing(self, *arguments: str, warp: bool = True, standby: bool = True, dscp: int = 7) -> str:
        ports = self.dir / "ru-direct-ports"
        ports.write_text("", encoding="utf-8")
        text = render(
            ROUTING,
            entry_client_interface="awg0",
            entry_client_subnet="10.66.0.0/24",
            entry_client_listen_address="10.66.0.1",
            entry_exit_interface="awg3",
            entry_standby_exit_enabled=standby,
            entry_standby_exit_interface="awg4",
            entry_ru_proxy_interface="sb-ru",
            entry_wan_interface="eth0",
            entry_exit_mark="0x1",
            entry_exit_table=100,
            entry_exit_rule_priority=100,
            entry_ru_mark="0x2",
            entry_ru_table=200,
            entry_ru_rule_priority=110,
            entry_ru_direct_tcp_ports_file=str(ports),
            entry_ru_proxy_disabled_flag=str(self.dir / "proxy.disabled"),
            entry_ru_proxy_manual_disabled_flag=str(self.dir / "proxy.manual-off"),
            entry_ru_proxy_udp_mode_path=str(self.dir / "proxy-udp.mode"),
            entry_ru_zone_cache_path=str(self.dir / "ru.zone"),
            entry_ru_proxy_enabled=False,
            entry_ru_proxy_scope="all",
            entry_ru_proxy_address_file=str(self.policy / "proxy-address"),
            exit_warp_enabled=warp,
            entry_warp_bypass_dscp=dscp,
        )
        script = self.install("awg-entry-routing", text)
        result = self.execute(script, *arguments)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stderr

    def warp_restore(self) -> list[str]:
        path = self.dir / "warp-restore.txt"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def test_set_exists_always_for_dnsmasq(self) -> None:
        for warp in (True, False):
            with self.subTest(warp=warp):
                self.calls.write_text("", encoding="utf-8")
                self.routing(warp=warp)
                self.assertIn(
                    "ipset create warp_bypass hash:ip family inet timeout 86400 maxelem 262144 -exist",
                    self.call_lines("ipset create warp_bypass"),
                )

    def test_with_warp_the_chain_marks_both_exit_tunnels(self) -> None:
        self.routing()
        self.assertEqual(self.warp_restore(), [
            "*mangle",
            f":{CHAIN} - [0:0]",
            f"-F {CHAIN}",
            # Метку клиента - стереть, потом поставить свою по набору.
            f"-A {CHAIN} -m dscp --dscp 7 -j DSCP --set-dscp 0",
            f"-A {CHAIN} -m set --match-set warp_bypass dst -j DSCP --set-dscp 7",
            "COMMIT",
        ])
        for tunnel in ("awg3", "awg4"):
            self.assertIn(f"iptables -w 10 -t mangle -A POSTROUTING -o {tunnel} -j {CHAIN}",
                          self.call_lines("iptables"))
        # Цепочку AWG_RU_PROXY строго разбирает awg-health: в ней ничего нового.
        rules = (self.dir / "restore.txt").read_text(encoding="utf-8")
        self.assertNotIn("dscp", rules.lower())
        self.assertNotIn("warp_bypass", rules)

    def test_routing_chain_is_the_same_with_and_without_warp(self) -> None:
        self.routing(warp=False)
        plain = (self.dir / "restore.txt").read_text(encoding="utf-8")
        self.routing(warp=True)
        self.assertEqual((self.dir / "restore.txt").read_text(encoding="utf-8"), plain)

    def test_without_warp_or_with_zero_the_chain_is_removed_once(self) -> None:
        for options in ({"warp": False}, {"dscp": 0}):
            with self.subTest(**options):
                self.routing()
                self.assertTrue((self.run_dir / "awg-entry-routing.warp-mark").exists())
                self.calls.write_text("", encoding="utf-8")
                (self.dir / "warp-restore.txt").unlink(missing_ok=True)
                self.routing(**options)
                self.assertEqual(self.warp_restore(), [])
                calls = self.call_lines("iptables")
                self.assertFalse([line for line in calls if f"-A POSTROUTING -o awg3 -j {CHAIN}" in line])
                self.assertIn(f"iptables -w 10 -t mangle -F {CHAIN}", calls)
                self.assertIn(f"iptables -w 10 -t mangle -X {CHAIN}", calls)
                # Переходы снимаются для обоих туннелей, даже если резервного уже нет.
                for tunnel in ("awg3", "awg4"):
                    self.assertIn(f"iptables -w 10 -t mangle -D POSTROUTING -o {tunnel} -j {CHAIN}", calls)
                self.assertFalse((self.run_dir / "awg-entry-routing.warp-mark").exists())
                # Следующие применения цепочку не трогают: правила без изменений
                # остаются без изменений (test_selective_proxy).
                self.calls.write_text("", encoding="utf-8")
                self.routing(**options)
                self.assertFalse([line for line in self.call_lines("iptables") if CHAIN in line])

    def test_remove_takes_the_chain_away(self) -> None:
        self.routing("remove")
        calls = self.call_lines("iptables")
        self.assertIn(f"iptables -w 10 -t mangle -X {CHAIN}", calls)

    def test_a_failed_chain_never_stops_routing(self) -> None:
        self.flag("warp-restore-fails")
        stderr = self.routing()
        self.assertIn("Цепочка меток warp-bypass не создана: сайты из списка идут через WARP.", stderr)
        calls = self.call_lines("iptables")
        self.assertFalse([line for line in calls if f"-A POSTROUTING -o awg3 -j {CHAIN}" in line])
        # Остальная маршрутизация применена: переход в цепочку AWG_RU_PROXY на месте.
        self.assertTrue([line for line in calls if "-A PREROUTING -i awg0 -s 10.66.0.0/24 -j AWG_RU_PROXY" in line])

    def test_one_exit_cascade_marks_only_its_tunnel(self) -> None:
        self.routing(standby=False)
        calls = self.call_lines("iptables")
        self.assertIn(f"iptables -w 10 -t mangle -A POSTROUTING -o awg3 -j {CHAIN}", calls)
        self.assertFalse([line for line in calls if f"-o awg4 -j {CHAIN}" in line])


    def test_script_with_the_chain_passes_shellcheck(self) -> None:
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("нет shellcheck")
        self.routing()
        result = subprocess.run(
            [shellcheck, "-s", "bash", str(self.dir / "awg-entry-routing")], capture_output=True, text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)


class AgreementTests(unittest.TestCase):
    def test_entry_and_exit_use_the_same_dscp(self) -> None:
        entry = yaml.safe_load(ENTRY_DEFAULTS.read_text(encoding="utf-8"))
        exit_defaults = yaml.safe_load(EXIT_DEFAULTS.read_text(encoding="utf-8"))
        self.assertEqual(entry["entry_warp_bypass_dscp"], exit_defaults["exit_warp_bypass_dscp"])
        self.assertEqual(entry["entry_warp_bypass_dscp"], 7)
        self.assertIn("'bypass_dscp': exit_warp_bypass_dscp | int", EXIT_TEMPLATE.read_text(encoding="utf-8"))
        self.assertIn("entry_warp_bypass_dscp | int", ROUTING.read_text(encoding="utf-8"))

    def test_strict_health_does_not_depend_on_the_marks(self) -> None:
        # Сбой меток - сайт идёт через WARP, как без списка. Строгая проверка из-за
        # этого падать не должна (урок 2026-12-07).
        health = HEALTH.read_text(encoding="utf-8")
        self.assertNotIn(CHAIN, health)
        self.assertNotIn("KALIMERA-WARP-BYPASS", health)

    def test_promise_of_the_list_command_is_documented(self) -> None:
        admin = DOMAIN_ADMIN.read_text(encoding="utf-8")
        self.assertIn("EXIT выпускает", admin)
        docs = DOCS.read_text(encoding="utf-8")
        for phrase in ("warp-bypass", "DSCP", "KALIMERA-WARP-BYPASS", CHAIN, "4086", "4087"):
            self.assertIn(phrase, docs)


if __name__ == "__main__":
    unittest.main()
